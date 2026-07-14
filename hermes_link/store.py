from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import time
from typing import Any, Iterable

from .migrations import Migration, apply_migrations
from .models import FileRecord, LinkTask, NodeRecord, PairingRecord, utc_now
from .secrets import ensure_private_dir, hash_token, secure_file_mode


def _parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _cutoff_at(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# Statuses a LinkTask never leaves once reached -- the only tasks retention is
# ever allowed to prune. Mirrors HubStore's own terminal-status set.
_TERMINAL_TASK_STATUSES = ("succeeded", "failed", "timed_out", "cancelled")


# Schema history for the Link node store. Append new migrations here; never edit
# an already-released migration in place.
_MIGRATIONS = [
    Migration(
        1,
        "initial link node schema",
        sql="""
        create table if not exists nodes(
          node_id text primary key,
          display_name text not null,
          base_url text not null,
          capabilities_json text not null,
          created_at text not null,
          updated_at text not null
        );
        create table if not exists pairings(
          peer_node_id text primary key,
          peer_base_url text not null,
          shared_secret text not null,
          trust_level text not null,
          created_at text not null
        );
        create table if not exists pairing_tokens(
          token text primary key,
          created_at text not null,
          expires_at text not null,
          used_at text
        );
        create table if not exists tasks(
          task_id text primary key,
          peer_node_id text not null,
          prompt text not null,
          options_json text not null,
          status text not null,
          created_at text not null,
          started_at text,
          finished_at text,
          exit_code integer,
          stdout text not null default '',
          stderr text not null default ''
        );
        create table if not exists nonces(
          peer_node_id text not null,
          nonce text not null,
          seen_at text not null,
          primary key(peer_node_id, nonce)
        );
        create table if not exists audit(
          id integer primary key autoincrement,
          at text not null,
          event_type text not null,
          peer_node_id text,
          task_id text,
          summary text not null,
          details_json text not null
        );
        create table if not exists files(
          file_id text primary key,
          peer_node_id text not null,
          filename text not null,
          stored_path text not null,
          size_bytes integer not null,
          sha256 text not null,
          mime_type text not null,
          created_at text not null
        );
        """,
    ),
    Migration(
        2,
        "add pairings.granted_capabilities_json",
        sql="""
        alter table pairings add column granted_capabilities_json text;
        """,
    ),
    Migration(
        3,
        "hash pairing_tokens.token at rest (application-level change; no schema change; "
        "new tokens are stored as sha256 hex digests, existing plaintext rows are left as-is "
        "and simply stop validating once expired)",
    ),
    Migration(
        4,
        "add self_monitoring table for the latest local observation",
        sql="""
        create table if not exists self_monitoring(
          id integer primary key check (id = 1),
          observation_json text not null,
          observed_at text not null
        );
        """,
    ),
]


class LinkStore:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)

    def _connect(self) -> sqlite3.Connection:
        ensure_private_dir(self.db_path.parent)
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        secure_file_mode(self.db_path)
        return conn

    def init_schema(self) -> None:
        with self._connect() as conn:
            apply_migrations(conn, _MIGRATIONS)

    def upsert_node(self, node: NodeRecord) -> None:
        now = utc_now()
        created_at = node.created_at or now
        with self._connect() as conn:
            conn.execute(
                """
                insert into nodes(node_id, display_name, base_url, capabilities_json, created_at, updated_at)
                values (?, ?, ?, ?, ?, ?)
                on conflict(node_id) do update set
                  display_name=excluded.display_name,
                  base_url=excluded.base_url,
                  capabilities_json=excluded.capabilities_json,
                  updated_at=excluded.updated_at
                """,
                (node.node_id, node.display_name, node.base_url, json.dumps(node.capabilities), created_at, now),
            )

    def get_node(self, node_id: str) -> NodeRecord | None:
        with self._connect() as conn:
            row = conn.execute("select * from nodes where node_id=?", (node_id,)).fetchone()
        return self._row_to_node(row) if row else None

    def list_nodes(self) -> list[NodeRecord]:
        with self._connect() as conn:
            rows = conn.execute("select * from nodes order by node_id").fetchall()
        return [self._row_to_node(row) for row in rows]

    def upsert_pairing(self, pairing: PairingRecord) -> None:
        granted_json = json.dumps(pairing.granted_capabilities) if pairing.granted_capabilities is not None else None
        with self._connect() as conn:
            conn.execute(
                """
                insert into pairings(peer_node_id, peer_base_url, shared_secret, trust_level, created_at, granted_capabilities_json)
                values (?, ?, ?, ?, ?, ?)
                on conflict(peer_node_id) do update set
                  peer_base_url=excluded.peer_base_url,
                  shared_secret=excluded.shared_secret,
                  trust_level=excluded.trust_level,
                  granted_capabilities_json=excluded.granted_capabilities_json
                """,
                (pairing.peer_node_id, pairing.peer_base_url, pairing.shared_secret, pairing.trust_level, pairing.created_at or utc_now(), granted_json),
            )

    def get_pairing(self, peer_node_id: str) -> PairingRecord | None:
        with self._connect() as conn:
            row = conn.execute("select * from pairings where peer_node_id=?", (peer_node_id,)).fetchone()
        return self._row_to_pairing(row) if row else None

    def list_pairings(self) -> list[PairingRecord]:
        with self._connect() as conn:
            rows = conn.execute("select * from pairings order by peer_node_id").fetchall()
        return [self._row_to_pairing(row) for row in rows]

    def set_pairing_granted_capabilities(self, peer_node_id: str, capabilities: list[str]) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "update pairings set granted_capabilities_json=? where peer_node_id=?",
                (json.dumps(sorted(set(capabilities))), peer_node_id),
            )
        return cur.rowcount > 0

    def delete_pairing(self, peer_node_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("delete from pairings where peer_node_id=?", (peer_node_id,))
        return cur.rowcount > 0

    def create_pairing_token(self, token: str, ttl_seconds: int) -> dict[str, Any]:
        now_dt = datetime.now(timezone.utc).replace(microsecond=0)
        expires_dt = now_dt + timedelta(seconds=ttl_seconds)
        created_at = now_dt.isoformat().replace("+00:00", "Z")
        expires_at = expires_dt.isoformat().replace("+00:00", "Z")
        with self._connect() as conn:
            conn.execute(
                "insert into pairing_tokens(token, created_at, expires_at, used_at) values (?, ?, ?, null)",
                (hash_token(token), created_at, expires_at),
            )
        return {"token": token, "created_at": created_at, "expires_at": expires_at, "used_at": None}

    def get_pairing_token(self, token: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("select * from pairing_tokens where token=?", (hash_token(token),)).fetchone()
        return dict(row) if row else None

    def consume_pairing_token(self, token: str) -> tuple[bool, str]:
        row = self.get_pairing_token(token)
        if not row:
            return False, "invalid"
        if row["used_at"]:
            return False, "used"
        if _parse_utc(row["expires_at"]) < datetime.now(timezone.utc):
            return False, "expired"
        with self._connect() as conn:
            cur = conn.execute("update pairing_tokens set used_at=? where token=? and used_at is null", (utc_now(), hash_token(token)))
        return (cur.rowcount == 1, "ok" if cur.rowcount == 1 else "used")

    def create_task(self, task: LinkTask) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                insert into tasks(task_id, peer_node_id, prompt, options_json, status, created_at, started_at, finished_at, exit_code, stdout, stderr)
                values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (task.task_id, task.peer_node_id, task.prompt, json.dumps(task.options), task.status, task.created_at, task.started_at, task.finished_at, task.exit_code, task.stdout, task.stderr),
            )

    def update_task(self, task_id: str, **fields: Any) -> None:
        if not fields:
            return
        allowed = {"status", "started_at", "finished_at", "exit_code", "stdout", "stderr"}
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError(f"unsupported task fields: {sorted(unknown)}")
        assignments = ", ".join(f"{key}=?" for key in fields)
        values = list(fields.values()) + [task_id]
        with self._connect() as conn:
            conn.execute(f"update tasks set {assignments} where task_id=?", values)

    def get_task(self, task_id: str) -> LinkTask | None:
        with self._connect() as conn:
            row = conn.execute("select * from tasks where task_id=?", (task_id,)).fetchone()
        return self._row_to_task(row) if row else None

    def record_nonce(self, peer_node_id: str, nonce: str) -> bool:
        try:
            with self._connect() as conn:
                conn.execute("insert into nonces(peer_node_id, nonce, seen_at) values (?, ?, ?)", (peer_node_id, nonce, utc_now()))
            return True
        except sqlite3.IntegrityError:
            return False

    def add_audit(self, event_type: str, peer_node_id: str | None = None, task_id: str | None = None, summary: str = "", details: dict[str, Any] | None = None) -> None:
        with self._connect() as conn:
            conn.execute(
                "insert into audit(at, event_type, peer_node_id, task_id, summary, details_json) values (?, ?, ?, ?, ?, ?)",
                (utc_now(), event_type, peer_node_id, task_id, summary, json.dumps(details or {}, sort_keys=True)),
            )

    def save_monitoring_observation(self, observation: dict[str, Any], observed_at: str | None = None) -> None:
        observed_at = observed_at or utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                insert into self_monitoring(id, observation_json, observed_at) values (1, ?, ?)
                on conflict(id) do update set
                  observation_json=excluded.observation_json,
                  observed_at=excluded.observed_at
                """,
                (json.dumps(observation, sort_keys=True), observed_at),
            )

    def get_monitoring_observation(self) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("select observation_json, observed_at from self_monitoring where id=1").fetchone()
        if not row:
            return None
        return {"observation": json.loads(row["observation_json"]), "observed_at": row["observed_at"]}

    def create_file(self, file: FileRecord) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                insert into files(file_id, peer_node_id, filename, stored_path, size_bytes, sha256, mime_type, created_at)
                values (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (file.file_id, file.peer_node_id, file.filename, file.stored_path, file.size_bytes, file.sha256, file.mime_type, file.created_at),
            )

    def get_file(self, file_id: str) -> FileRecord | None:
        with self._connect() as conn:
            row = conn.execute("select * from files where file_id=?", (file_id,)).fetchone()
        return self._row_to_file(row) if row else None

    def list_files(self, peer_node_id: str, limit: int = 50) -> list[FileRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "select * from files where peer_node_id=? order by created_at desc limit ?",
                (peer_node_id, limit),
            ).fetchall()
        return [self._row_to_file(row) for row in rows]

    def list_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("select * from audit order by id desc limit ?", (limit,)).fetchall()
        return [dict(row) | {"details": json.loads(row["details_json"])} for row in rows]

    def prune_nonces(self, older_than_days: int, *, dry_run: bool = True) -> int:
        cutoff = _cutoff_at(older_than_days)
        with self._connect() as conn:
            if dry_run:
                return conn.execute("select count(*) from nonces where seen_at < ?", (cutoff,)).fetchone()[0]
            return conn.execute("delete from nonces where seen_at < ?", (cutoff,)).rowcount

    def prune_pairing_tokens(self, older_than_days: int, *, dry_run: bool = True) -> int:
        """Delete pairing tokens that are used or expired, and have been so for
        at least `older_than_days`. Never touches an unexpired, unused (active)
        token regardless of age."""
        cutoff = _cutoff_at(older_than_days)
        condition = "(used_at is not null and used_at < ?) or (expires_at < ?)"
        with self._connect() as conn:
            if dry_run:
                return conn.execute(f"select count(*) from pairing_tokens where {condition}", (cutoff, cutoff)).fetchone()[0]
            return conn.execute(f"delete from pairing_tokens where {condition}", (cutoff, cutoff)).rowcount

    def prune_tasks(self, older_than_days: int, *, dry_run: bool = True) -> int:
        """Delete tasks in a terminal status whose finished_at (or created_at,
        if never finished) is older than `older_than_days`. Never touches a
        queued/running task, no matter how old."""
        cutoff = _cutoff_at(older_than_days)
        placeholders = ",".join("?" for _ in _TERMINAL_TASK_STATUSES)
        params = (*_TERMINAL_TASK_STATUSES, cutoff)
        condition = f"status in ({placeholders}) and coalesce(finished_at, created_at) < ?"
        with self._connect() as conn:
            if dry_run:
                return conn.execute(f"select count(*) from tasks where {condition}", params).fetchone()[0]
            return conn.execute(f"delete from tasks where {condition}", params).rowcount

    def prune_audit(self, older_than_days: int, *, dry_run: bool = True) -> int:
        cutoff = _cutoff_at(older_than_days)
        with self._connect() as conn:
            if dry_run:
                return conn.execute("select count(*) from audit where at < ?", (cutoff,)).fetchone()[0]
            return conn.execute("delete from audit where at < ?", (cutoff,)).rowcount

    def prune_file_records(self, older_than_days: int, *, dry_run: bool = True) -> int:
        """Delete file records older than `older_than_days`, along with their
        backing file. A backing file that is already missing is not an error --
        the record is still pruned."""
        cutoff = _cutoff_at(older_than_days)
        with self._connect() as conn:
            rows = conn.execute("select file_id, stored_path from files where created_at < ?", (cutoff,)).fetchall()
            if dry_run:
                return len(rows)
            for row in rows:
                try:
                    Path(row["stored_path"]).unlink(missing_ok=True)
                except OSError:
                    pass
                conn.execute("delete from files where file_id=?", (row["file_id"],))
        return len(rows)

    def prune_orphaned_staged_files(self, staging_dirs: Iterable[str | Path], min_age_seconds: int = 3600, *, dry_run: bool = True) -> int:
        """Remove files sitting in a staging directory that no `files` row
        references (e.g. left behind by a crash between writing the file and
        recording it), and are at least `min_age_seconds` old so an in-progress
        write is never mistaken for an orphan. Missing directories and
        per-file OS errors are skipped rather than raised."""
        with self._connect() as conn:
            referenced = {row["stored_path"] for row in conn.execute("select stored_path from files").fetchall()}
        now = time.time()
        count = 0
        for staging_dir in staging_dirs:
            staging_dir = Path(staging_dir)
            if not staging_dir.is_dir():
                continue
            for entry in staging_dir.iterdir():
                try:
                    if not entry.is_file() or str(entry) in referenced:
                        continue
                    if now - entry.stat().st_mtime < min_age_seconds:
                        continue
                    count += 1
                    if not dry_run:
                        entry.unlink(missing_ok=True)
                except OSError:
                    continue
        return count

    @staticmethod
    def _row_to_node(row: sqlite3.Row) -> NodeRecord:
        return NodeRecord(row["node_id"], row["display_name"], row["base_url"], json.loads(row["capabilities_json"]), row["created_at"], row["updated_at"])

    @staticmethod
    def _row_to_pairing(row: sqlite3.Row) -> PairingRecord:
        granted_raw = row["granted_capabilities_json"] if "granted_capabilities_json" in row.keys() else None
        granted = json.loads(granted_raw) if granted_raw is not None else None
        return PairingRecord(row["peer_node_id"], row["peer_base_url"], row["shared_secret"], row["trust_level"], row["created_at"], granted)

    @staticmethod
    def _row_to_task(row: sqlite3.Row) -> LinkTask:
        return LinkTask(
            task_id=row["task_id"], peer_node_id=row["peer_node_id"], prompt=row["prompt"], options=json.loads(row["options_json"]),
            status=row["status"], created_at=row["created_at"], started_at=row["started_at"], finished_at=row["finished_at"],
            exit_code=row["exit_code"], stdout=row["stdout"], stderr=row["stderr"],
        )

    @staticmethod
    def _row_to_file(row: sqlite3.Row) -> FileRecord:
        return FileRecord(
            file_id=row["file_id"], peer_node_id=row["peer_node_id"], filename=row["filename"],
            stored_path=row["stored_path"], size_bytes=row["size_bytes"], sha256=row["sha256"],
            mime_type=row["mime_type"], created_at=row["created_at"],
        )
