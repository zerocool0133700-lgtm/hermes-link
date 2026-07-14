from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import random
import secrets
import sqlite3
import threading
from typing import Any, Callable
import urllib.error
import urllib.request
from urllib.parse import urlparse

from .executor import run_hermes_task
from .authorization import BUNDLES, is_authorized
from .crypto import NODE_HEADER, verify_request_signature
from .http_limits import DEFAULT_HTTP_LIMITS, HeaderTooLarge, HttpLimits, PayloadTooLarge, check_prompt_size, check_result_size, read_limited_body
from .migrations import Migration, apply_migrations
from .models import utc_now
from .monitoring import derive_status
from .protocol import PROTOCOL_VERSION, PROTOCOL_VERSION_HEADER, json_response, negotiate_protocol_version, parse_json_body
from .release_ops import (
    APPROVAL_REQUIRED_ACTIONS,
    RELEASE_ACTION_CAPABILITY,
    RELEASE_ACTIONS,
    InvalidReleaseVersion,
    ReleaseOperationExecution,
    ReleaseTargetOutsidePrefix,
    UnknownReleaseAction,
    run_release_operation,
    sanitize_output,
    validate_calver,
)
from .secrets import ensure_private_dir, hash_token, secure_file_mode


HUB_NODE_ONLINE_TTL_SECONDS = 90


def _add_shared_secret_column(conn: sqlite3.Connection) -> None:
    # Idempotent against databases that already grew the column via the old ad hoc
    # try/except alter (pre-migration-framework production hubs).
    columns = {row[1] for row in conn.execute("pragma table_info(nodes)")}
    if "shared_secret" not in columns:
        conn.execute("alter table nodes add column shared_secret text")


# Schema history for the hub store. Version 1 is the original base schema (with
# nodes lacking shared_secret); version 2 formalizes the shared_secret column that
# was previously bolted on with an ad hoc alter; version 3 adds the nonces table
# used for replay defense on the legacy HMAC-signed node path; version 4 adds the
# granted_capabilities_json column used for request-time capability enforcement;
# version 5 is an application-level marker for the switch to storing
# enrollment_tokens.token as a sha256 hash instead of plaintext (no DDL change).
# Append future migrations here.
_HUB_MIGRATIONS = [
    Migration(
        1,
        "initial hub schema",
        sql="""
        create table if not exists nodes(
          node_id text primary key,
          display_name text not null,
          base_url text not null,
          capabilities_json text not null,
          node_token text not null unique,
          created_at text not null,
          updated_at text not null,
          last_seen_at text
        );
        create table if not exists aliases(
          alias text primary key,
          node_id text not null
        );
        create table if not exists enrollment_tokens(
          token text primary key,
          allowed_node_id text,
          aliases_json text not null,
          created_at text not null,
          expires_at text not null,
          used_at text
        );
        create table if not exists hub_tasks(
          task_id text primary key,
          from_node_id text not null,
          to_node_id text not null,
          prompt text not null,
          options_json text not null,
          status text not null,
          created_at text not null,
          claimed_at text,
          finished_at text,
          exit_code integer,
          stdout text not null default '',
          stderr text not null default ''
        );
        """,
    ),
    Migration(2, "add nodes.shared_secret", fn=_add_shared_secret_column),
    Migration(
        3,
        "add nonces table for signed-request replay defense",
        sql="""
        create table if not exists nonces(
          node_id text not null,
          nonce text not null,
          seen_at text not null,
          primary key(node_id, nonce)
        );
        """,
    ),
    Migration(
        4,
        "add nodes.granted_capabilities_json",
        sql="""
        alter table nodes add column granted_capabilities_json text;
        """,
    ),
    Migration(
        5,
        "hash enrollment_tokens.token at rest (application-level change; no schema change; "
        "new tokens are stored as sha256 hex digests, existing plaintext rows are left as-is "
        "and simply stop validating once expired)",
    ),
    Migration(
        6,
        "add hub_tasks lease columns for durable claim/result tracking",
        sql="""
        alter table hub_tasks add column lease_id text;
        alter table hub_tasks add column lease_owner text;
        alter table hub_tasks add column lease_expires_at text;
        """,
    ),
    Migration(
        7,
        "add node_observations table for latest per-node monitoring state",
        sql="""
        create table if not exists node_observations(
          node_id text primary key,
          observation_json text not null,
          observed_at text not null
        );
        """,
    ),
    Migration(
        8,
        "add release_operations queue and release_operation_events audit trail",
        sql="""
        create table if not exists release_operations(
          operation_id text primary key,
          requester_node_id text not null,
          target_node_id text not null,
          action text not null,
          version text,
          idempotency_key text,
          status text not null,
          approval_state text not null,
          created_at text not null,
          updated_at text not null,
          approved_at text,
          approved_by text,
          claimed_at text,
          finished_at text,
          exit_code integer,
          stdout text not null default '',
          stderr text not null default '',
          lease_id text,
          lease_owner text,
          lease_expires_at text
        );
        create unique index if not exists release_operations_idempotency
          on release_operations(requester_node_id, idempotency_key)
          where idempotency_key is not null;
        create table if not exists release_operation_events(
          id integer primary key autoincrement,
          operation_id text not null,
          at text not null,
          event_type text not null,
          actor_node_id text,
          details_json text not null
        );
        """,
    ),
]

# Default lease duration granted to a worker on claim. Must comfortably outlive
# a task's own execution timeout (hub_worker_once's max_timeout_seconds) plus
# request round-trip slack, so a healthy in-flight task is never mistaken for
# abandoned and recovered out from under its worker.
DEFAULT_LEASE_SECONDS = 900

_TERMINAL_TASK_STATUSES = {"succeeded", "failed", "timed_out", "cancelled"}


class StaleLease(Exception):
    """A result was submitted with a lease_id that no longer matches the task's
    current lease -- e.g. a worker reconnecting after its lease was recovered
    and reassigned to another claim attempt. Rejecting this prevents a stale,
    duplicate execution from clobbering a fresher attempt's result."""


class StaleReleaseOperationLease(Exception):
    """Same as StaleLease, for the release-operation queue."""


class InvalidReleaseOperation(ValueError):
    """A release operation request failed validation (unknown action, missing/
    malformed version, or a version supplied for an action that doesn't take one)."""


_RELEASE_APPROVAL_REQUIRED_ACTIONS = APPROVAL_REQUIRED_ACTIONS
_RELEASE_TERMINAL_STATUSES = {"succeeded", "failed", "timed_out"}

# verify_request_signature's default max_skew_seconds. A nonce can only ever be
# relevant to the skew check while `abs(now - timestamp) <= max_skew_seconds`, so
# once a nonce's seen_at is older than DEFAULT_MAX_SKEW_SECONDS it can never again
# pair with a timestamp that would pass the skew check. NONCE_PRUNE_SAFETY_FACTOR
# doubles that bound before pruning purely as a safety margin (clock drift, slow
# request handling, etc.) -- pruning is always well behind the point where the
# skew check alone would already reject a replay, so it can never open a replay
# window.
DEFAULT_MAX_SKEW_SECONDS = 300
NONCE_PRUNE_SAFETY_FACTOR = 2


def _parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _cutoff_at(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _online_from_last_seen(last_seen_at: str | None, ttl_seconds: int = HUB_NODE_ONLINE_TTL_SECONDS) -> tuple[bool, int | None]:
    if not last_seen_at:
        return False, None
    try:
        age = int((datetime.now(timezone.utc) - _parse_utc(last_seen_at)).total_seconds())
    except (TypeError, ValueError):
        return False, None
    return age <= ttl_seconds, max(age, 0)


class HubHTTPServer(HTTPServer):
    allow_reuse_address = True


class HubStore:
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
            apply_migrations(conn, _HUB_MIGRATIONS)

    def create_enrollment_token(self, allowed_node_id: str | None = None, ttl_seconds: int = 600, aliases: list[str] | None = None) -> dict[str, Any]:
        token = secrets.token_urlsafe(24)
        now_dt = datetime.now(timezone.utc).replace(microsecond=0)
        expires_dt = now_dt + timedelta(seconds=ttl_seconds)
        row = {
            "token": token,
            "allowed_node_id": allowed_node_id,
            "aliases": aliases or [],
            "created_at": now_dt.isoformat().replace("+00:00", "Z"),
            "expires_at": expires_dt.isoformat().replace("+00:00", "Z"),
            "used_at": None,
        }
        with self._connect() as conn:
            conn.execute(
                "insert into enrollment_tokens(token, allowed_node_id, aliases_json, created_at, expires_at, used_at) values (?, ?, ?, ?, ?, null)",
                (hash_token(row["token"]), row["allowed_node_id"], json.dumps(row["aliases"]), row["created_at"], row["expires_at"]),
            )
        return row

    def consume_enrollment_token(self, token: str, node_id: str | None = None) -> tuple[bool, str, dict[str, Any] | None]:
        token_hash = hash_token(token)
        with self._connect() as conn:
            row = conn.execute("select * from enrollment_tokens where token=?", (token_hash,)).fetchone()
            if not row:
                return False, "invalid", None
            data = dict(row) | {"aliases": json.loads(row["aliases_json"])}
            if row["used_at"]:
                return False, "used", data
            if _parse_utc(row["expires_at"]) < datetime.now(timezone.utc):
                return False, "expired", data
            if row["allowed_node_id"] and node_id and row["allowed_node_id"] != node_id:
                return False, "wrong_node", data
            cur = conn.execute("update enrollment_tokens set used_at=? where token=? and used_at is null", (utc_now(), token_hash))
        return (cur.rowcount == 1, "ok" if cur.rowcount == 1 else "used", data)

    def register_node(
        self,
        node_id: str,
        display_name: str,
        base_url: str,
        capabilities: dict[str, Any] | None = None,
        aliases: list[str] | None = None,
        node_token: str | None = None,
        shared_secret: str | None = None,
        granted_capabilities: list[str] | None = None,
    ) -> str:
        now = utc_now()
        token = node_token or secrets.token_urlsafe(32)
        effective_grants = granted_capabilities if granted_capabilities is not None else sorted(BUNDLES["development-worker"])
        granted_json = json.dumps(effective_grants)
        with self._connect() as conn:
            conn.execute(
                """
                insert into nodes(node_id, display_name, base_url, capabilities_json, node_token, shared_secret, created_at, updated_at, last_seen_at, granted_capabilities_json)
                values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                on conflict(node_id) do update set
                  display_name=excluded.display_name,
                  base_url=excluded.base_url,
                  capabilities_json=excluded.capabilities_json,
                  node_token=excluded.node_token,
                  shared_secret=excluded.shared_secret,
                  updated_at=excluded.updated_at,
                  last_seen_at=excluded.last_seen_at,
                  granted_capabilities_json=excluded.granted_capabilities_json
                """,
                (node_id, display_name, base_url, json.dumps(capabilities or {}, sort_keys=True), token, shared_secret, now, now, now, granted_json),
            )
            conn.execute("insert or replace into aliases(alias, node_id) values (?, ?)", (node_id, node_id))
            for alias in aliases or []:
                conn.execute("insert or replace into aliases(alias, node_id) values (?, ?)", (alias, node_id))
        return token

    def get_granted_capabilities(self, node_id: str) -> list[str] | None:
        """Read a node's granted capability list back out (None is denied)."""
        with self._connect() as conn:
            row = conn.execute("select granted_capabilities_json from nodes where node_id=?", (node_id,)).fetchone()
        if not row or row["granted_capabilities_json"] is None:
            return None
        return json.loads(row["granted_capabilities_json"])

    def set_granted_capabilities(self, node_id: str, capabilities: list[str]) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "update nodes set granted_capabilities_json=?, updated_at=? where node_id=?",
                (json.dumps(sorted(set(capabilities))), utc_now(), node_id),
            )
        return cur.rowcount > 0

    def node_for_token(self, token: str | None) -> dict[str, Any] | None:
        if not token:
            return None
        with self._connect() as conn:
            row = conn.execute("select * from nodes where node_token=?", (token,)).fetchone()
            if row:
                conn.execute("update nodes set last_seen_at=? where node_token=?", (utc_now(), token))
        return self._row_to_node(row) if row else None

    def node_with_secret(self, node_id: str) -> tuple[dict[str, Any], str] | None:
        with self._connect() as conn:
            row = conn.execute("select * from nodes where node_id=?", (node_id,)).fetchone()
        if not row or not row["shared_secret"]:
            return None
        return self._row_to_node(row), row["shared_secret"]

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("select * from nodes where node_id=?", (node_id,)).fetchone()
        return self._row_to_node(row) if row else None

    def save_node_observation(self, node_id: str, observation: dict[str, Any], observed_at: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                insert into node_observations(node_id, observation_json, observed_at) values (?, ?, ?)
                on conflict(node_id) do update set
                  observation_json=excluded.observation_json,
                  observed_at=excluded.observed_at
                """,
                (node_id, json.dumps(observation, sort_keys=True), observed_at),
            )

    def get_node_observation(self, node_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("select observation_json, observed_at from node_observations where node_id=?", (node_id,)).fetchone()
        if not row:
            return None
        return {"observation": json.loads(row["observation_json"]), "observed_at": row["observed_at"]}

    def record_nonce(self, node_id: str, nonce: str, max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS) -> bool:
        """Atomically record a (node_id, nonce) pair; returns False on replay.

        Relies on the nonces table's primary key to detect reuse via
        sqlite3.IntegrityError, mirroring LinkStore.record_nonce. Also prunes
        rows old enough that they can no longer matter to the timestamp-skew
        check (see NONCE_PRUNE_SAFETY_FACTOR above) so the table doesn't grow
        without bound.
        """
        self._prune_nonces(max_skew_seconds)
        try:
            with self._connect() as conn:
                conn.execute("insert into nonces(node_id, nonce, seen_at) values (?, ?, ?)", (node_id, nonce, utc_now()))
            return True
        except sqlite3.IntegrityError:
            return False

    def _prune_nonces(self, max_skew_seconds: int) -> None:
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=NONCE_PRUNE_SAFETY_FACTOR * max_skew_seconds)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with self._connect() as conn:
            conn.execute("delete from nonces where seen_at < ?", (cutoff,))

    def prune_nonces(self, older_than_days: int, *, dry_run: bool = True) -> int:
        """Retention sweep for the nonces table, independent of the
        skew-window pruning `_prune_nonces` already does on every record_nonce
        call. Exists as a backstop for a hub that has gone fully idle (no
        record_nonce calls at all to trigger the lazy skew-window prune)."""
        cutoff = _cutoff_at(older_than_days)
        with self._connect() as conn:
            if dry_run:
                return conn.execute("select count(*) from nonces where seen_at < ?", (cutoff,)).fetchone()[0]
            return conn.execute("delete from nonces where seen_at < ?", (cutoff,)).rowcount

    def prune_enrollment_tokens(self, older_than_days: int, *, dry_run: bool = True) -> int:
        """Delete enrollment tokens that are used or expired, and have been so
        for at least `older_than_days`. Never touches an unexpired, unused
        (active) token regardless of age."""
        cutoff = _cutoff_at(older_than_days)
        condition = "(used_at is not null and used_at < ?) or (expires_at < ?)"
        with self._connect() as conn:
            if dry_run:
                return conn.execute(f"select count(*) from enrollment_tokens where {condition}", (cutoff, cutoff)).fetchone()[0]
            return conn.execute(f"delete from enrollment_tokens where {condition}", (cutoff, cutoff)).rowcount

    def prune_hub_tasks(self, older_than_days: int, *, dry_run: bool = True) -> int:
        """Delete hub tasks in a terminal status whose finished_at (or
        created_at, if never finished) is older than `older_than_days`. Never
        touches a pending/running task, no matter how old."""
        cutoff = _cutoff_at(older_than_days)
        placeholders = ",".join("?" for _ in _TERMINAL_TASK_STATUSES)
        params = (*_TERMINAL_TASK_STATUSES, cutoff)
        condition = f"status in ({placeholders}) and coalesce(finished_at, created_at) < ?"
        with self._connect() as conn:
            if dry_run:
                return conn.execute(f"select count(*) from hub_tasks where {condition}", params).fetchone()[0]
            return conn.execute(f"delete from hub_tasks where {condition}", params).rowcount

    def resolve_node_id(self, node_or_alias: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute("select node_id from aliases where alias=?", (node_or_alias,)).fetchone()
        return row["node_id"] if row else None

    def list_nodes(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("select node_id, display_name, base_url, capabilities_json, created_at, updated_at, last_seen_at from nodes order by node_id").fetchall()
        nodes = [self._row_to_node(row) for row in rows]
        aliases = self.list_aliases()
        for node in nodes:
            node["aliases"] = aliases.get(node["node_id"], [])
        return nodes

    def list_aliases(self) -> dict[str, list[str]]:
        with self._connect() as conn:
            rows = conn.execute("select alias, node_id from aliases order by alias").fetchall()
        aliases: dict[str, list[str]] = {}
        for row in rows:
            alias = row["alias"]
            node_id = row["node_id"]
            if alias == node_id:
                continue
            aliases.setdefault(node_id, []).append(alias)
        return aliases

    def list_profiles(self) -> list[dict[str, Any]]:
        profiles: list[dict[str, Any]] = []
        for node in self.list_nodes():
            capabilities = node.get("capabilities") or {}
            names = capabilities.get("profiles") if isinstance(capabilities, dict) else None
            if not isinstance(names, list) or not names:
                names = ["default"]
            for profile in names:
                if not isinstance(profile, str) or not profile:
                    continue
                profiles.append(
                    {
                        "id": f"link:{node['node_id']}/{profile}",
                        "node_id": node["node_id"],
                        "profile": profile,
                        "display_name": f"{node.get('display_name') or node['node_id']} / {profile}",
                        "aliases": node.get("aliases") or [],
                        "base_url": node.get("base_url"),
                        "last_seen_at": node.get("last_seen_at"),
                        "last_seen_age_seconds": node.get("last_seen_age_seconds"),
                        "online": bool(node.get("online")),
                        "capabilities": capabilities,
                    }
                )
        return profiles

    def create_task(self, from_node_id: str, to_node_id: str, prompt: str, options: dict[str, Any] | None = None) -> dict[str, Any]:
        resolved = self.resolve_node_id(to_node_id)
        if not resolved:
            raise KeyError(to_node_id)
        task_id = "hubtask_" + secrets.token_urlsafe(16)
        row = {
            "task_id": task_id,
            "from_node_id": from_node_id,
            "to_node_id": resolved,
            "prompt": prompt,
            "options": options or {},
            "status": "pending",
            "created_at": utc_now(),
            "claimed_at": None,
            "finished_at": None,
            "exit_code": None,
            "stdout": "",
            "stderr": "",
        }
        with self._connect() as conn:
            conn.execute(
                """
                insert into hub_tasks(task_id, from_node_id, to_node_id, prompt, options_json, status, created_at, claimed_at, finished_at, exit_code, stdout, stderr, lease_id, lease_owner, lease_expires_at)
                values (?, ?, ?, ?, ?, ?, ?, null, null, null, '', '', null, null, null)
                """,
                (task_id, from_node_id, resolved, prompt, json.dumps(options or {}, sort_keys=True), row["status"], row["created_at"]),
            )
        return row

    def claim_task(self, node_id: str, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> dict[str, Any] | None:
        now = utc_now()
        with self._connect() as conn:
            # Abandoned-task recovery: a lease that expired before the worker
            # finished (crash, network partition, stalled process) is swept
            # back to pending so it becomes claimable again -- by this node or
            # any other -- rather than being stuck "running" forever.
            conn.execute(
                "update hub_tasks set status='pending', lease_id=null, lease_owner=null, lease_expires_at=null "
                "where status='running' and lease_expires_at is not null and lease_expires_at < ?",
                (now,),
            )
            row = conn.execute("select * from hub_tasks where to_node_id=? and status='pending' order by created_at limit 1", (node_id,)).fetchone()
            if not row:
                return None
            lease_id = secrets.token_urlsafe(16)
            expires_at = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            conn.execute(
                "update hub_tasks set status='running', claimed_at=?, lease_id=?, lease_owner=?, lease_expires_at=? where task_id=? and status='pending'",
                (now, lease_id, node_id, expires_at, row["task_id"]),
            )
            row = conn.execute("select * from hub_tasks where task_id=?", (row["task_id"],)).fetchone()
        return self._row_to_task(row) if row else None

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("select * from hub_tasks where task_id=?", (task_id,)).fetchone()
        return self._row_to_task(row) if row else None

    def finish_task(self, task_id: str, node_id: str, status: str, exit_code: int | None, stdout: str, stderr: str, lease_id: str | None = None) -> dict[str, Any] | None:
        """Idempotent, lease-fenced result submission.

        A missing or mismatched lease ID raises StaleLease whenever the task
        has an active lease. A repeat submission for an already-terminal task
        with the matching lease is a no-op -- safe to retry on the wire.
        """
        with self._connect() as conn:
            row = conn.execute("select * from hub_tasks where task_id=?", (task_id,)).fetchone()
            if not row or row["to_node_id"] != node_id:
                return None
            if row["lease_id"] and row["lease_id"] != lease_id:
                raise StaleLease(task_id)
            if row["status"] in _TERMINAL_TASK_STATUSES:
                return self._row_to_task(row)
            conn.execute(
                "update hub_tasks set status=?, finished_at=?, exit_code=?, stdout=?, stderr=? where task_id=?",
                (status, utc_now(), exit_code, stdout, stderr, task_id),
            )
            row = conn.execute("select * from hub_tasks where task_id=?", (task_id,)).fetchone()
        return self._row_to_task(row) if row else None

    def cancel_task(self, task_id: str, node_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("select * from hub_tasks where task_id=?", (task_id,)).fetchone()
            if not row or row["from_node_id"] != node_id:
                return None
            if row["status"] in {"succeeded", "failed", "timed_out", "cancelled"}:
                return self._row_to_task(row)
            conn.execute(
                "update hub_tasks set status='cancelled', finished_at=?, exit_code=?, stdout=?, stderr=? where task_id=?",
                (utc_now(), None, row["stdout"] or "", "Cancelled by requester", task_id),
            )
            row = conn.execute("select * from hub_tasks where task_id=?", (task_id,)).fetchone()
        return self._row_to_task(row) if row else None

    # -- Release operations: a durable, typed queue separate from hub_tasks --
    # (Hermes prompt tasks). See docs/production-threat-model.md for the staged
    # updater contract and docs/node-roles-and-capabilities.md for the
    # release.check/release.stage/release.activate capability model.

    def _record_release_event(self, conn: sqlite3.Connection, operation_id: str, event_type: str, actor_node_id: str | None, details: dict[str, Any]) -> None:
        conn.execute(
            "insert into release_operation_events(operation_id, at, event_type, actor_node_id, details_json) values (?, ?, ?, ?, ?)",
            (operation_id, utc_now(), event_type, actor_node_id, json.dumps(details, sort_keys=True)),
        )

    def create_release_operation(
        self,
        requester_node_id: str,
        target_node_id: str,
        action: str,
        version: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if action not in RELEASE_ACTIONS:
            raise InvalidReleaseOperation(f"unknown release action: {action!r}")
        if action == "activate":
            if not version:
                raise InvalidReleaseOperation("activate requires a version")
            try:
                validate_calver(version)
            except InvalidReleaseVersion as exc:
                raise InvalidReleaseOperation(str(exc)) from exc
        elif version is not None:
            raise InvalidReleaseOperation(f"{action} does not take a version")

        resolved_target = self.resolve_node_id(target_node_id)
        if not resolved_target:
            raise KeyError(target_node_id)

        with self._connect() as conn:
            if idempotency_key:
                existing = conn.execute(
                    "select * from release_operations where requester_node_id=? and idempotency_key=?",
                    (requester_node_id, idempotency_key),
                ).fetchone()
                if existing:
                    return self._row_to_release_operation(existing)

            operation_id = "relop_" + secrets.token_urlsafe(16)
            now = utc_now()
            approval_required = action in _RELEASE_APPROVAL_REQUIRED_ACTIONS
            status = "awaiting_approval" if approval_required else "pending"
            approval_state = "pending" if approval_required else "not_required"
            try:
                conn.execute(
                    """
                    insert into release_operations(
                      operation_id, requester_node_id, target_node_id, action, version, idempotency_key,
                      status, approval_state, created_at, updated_at, approved_at, approved_by,
                      claimed_at, finished_at, exit_code, stdout, stderr, lease_id, lease_owner, lease_expires_at
                    ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, null, null, null, null, null, '', '', null, null, null)
                    """,
                    (operation_id, requester_node_id, resolved_target, action, version, idempotency_key, status, approval_state, now, now),
                )
            except sqlite3.IntegrityError:
                existing = conn.execute(
                    "select * from release_operations where requester_node_id=? and idempotency_key=?",
                    (requester_node_id, idempotency_key),
                ).fetchone()
                if existing:
                    return self._row_to_release_operation(existing)
                raise
            self._record_release_event(conn, operation_id, "requested", requester_node_id, {"action": action, "target_node_id": resolved_target, "version": version})
            row = conn.execute("select * from release_operations where operation_id=?", (operation_id,)).fetchone()
        return self._row_to_release_operation(row)

    def approve_release_operation(self, operation_id: str, approver_node_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("select * from release_operations where operation_id=?", (operation_id,)).fetchone()
            if not row:
                return None
            if row["approval_state"] != "pending":
                return self._row_to_release_operation(row)
            now = utc_now()
            conn.execute(
                "update release_operations set status='pending', approval_state='approved', approved_at=?, approved_by=?, updated_at=? where operation_id=?",
                (now, approver_node_id, now, operation_id),
            )
            self._record_release_event(conn, operation_id, "approved", approver_node_id, {})
            row = conn.execute("select * from release_operations where operation_id=?", (operation_id,)).fetchone()
        return self._row_to_release_operation(row)

    def get_release_operation(self, operation_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("select * from release_operations where operation_id=?", (operation_id,)).fetchone()
        return self._row_to_release_operation(row) if row else None

    def claim_release_operation(self, node_id: str, granted_capabilities: list[str] | None, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> dict[str, Any] | None:
        """Claim the oldest pending, approved operation targeted at `node_id`
        that `granted_capabilities` authorizes -- skipping (not claiming) any
        pending operation the caller isn't authorized to execute, so a
        lower-privileged worker never blocks a higher-privileged one behind it."""
        now = utc_now()
        with self._connect() as conn:
            conn.execute(
                "update release_operations set status='pending', lease_id=null, lease_owner=null, lease_expires_at=null "
                "where status='running' and lease_expires_at is not null and lease_expires_at < ?",
                (now,),
            )
            rows = conn.execute(
                "select * from release_operations where target_node_id=? and status='pending' order by created_at",
                (node_id,),
            ).fetchall()
            candidate = None
            for row in rows:
                capability = RELEASE_ACTION_CAPABILITY[row["action"]]
                if is_authorized(granted_capabilities, capability):
                    candidate = row
                    break
            if candidate is None:
                return None
            lease_id = secrets.token_urlsafe(16)
            expires_at = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            conn.execute(
                "update release_operations set status='running', claimed_at=?, lease_id=?, lease_owner=?, lease_expires_at=?, updated_at=? "
                "where operation_id=? and status='pending'",
                (now, lease_id, node_id, expires_at, now, candidate["operation_id"]),
            )
            self._record_release_event(conn, candidate["operation_id"], "claimed", node_id, {"lease_id": lease_id})
            row = conn.execute("select * from release_operations where operation_id=?", (candidate["operation_id"],)).fetchone()
        return self._row_to_release_operation(row) if row else None

    def finish_release_operation(
        self,
        operation_id: str,
        node_id: str,
        status: str,
        exit_code: int | None,
        stdout: str,
        stderr: str,
        lease_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Idempotent, lease-fenced result submission with bounded, sanitized
        output -- mirrors HubStore.finish_task's semantics for hub_tasks."""
        stdout = sanitize_output(stdout)
        stderr = sanitize_output(stderr)
        with self._connect() as conn:
            row = conn.execute("select * from release_operations where operation_id=?", (operation_id,)).fetchone()
            if not row or row["target_node_id"] != node_id:
                return None
            if row["lease_id"] and row["lease_id"] != lease_id:
                raise StaleReleaseOperationLease(operation_id)
            if row["status"] in _RELEASE_TERMINAL_STATUSES:
                return self._row_to_release_operation(row)
            now = utc_now()
            conn.execute(
                "update release_operations set status=?, finished_at=?, exit_code=?, stdout=?, stderr=?, updated_at=? where operation_id=?",
                (status, now, exit_code, stdout, stderr, now, operation_id),
            )
            self._record_release_event(conn, operation_id, "finished", node_id, {"status": status, "exit_code": exit_code})
            row = conn.execute("select * from release_operations where operation_id=?", (operation_id,)).fetchone()
        return self._row_to_release_operation(row) if row else None

    def list_release_operation_events(self, operation_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("select * from release_operation_events where operation_id=? order by id", (operation_id,)).fetchall()
        return [dict(row) | {"details": json.loads(row["details_json"])} for row in rows]

    @staticmethod
    def _row_to_release_operation(row: sqlite3.Row) -> dict[str, Any]:
        return dict(row)

    @staticmethod
    def _row_to_node(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        if "capabilities_json" in data:
            data["capabilities"] = json.loads(data.pop("capabilities_json"))
        if "granted_capabilities_json" in data:
            granted_raw = data.pop("granted_capabilities_json")
            data["granted_capabilities"] = json.loads(granted_raw) if granted_raw is not None else None
        online, age = _online_from_last_seen(data.get("last_seen_at"))
        data["online"] = online
        data["last_seen_age_seconds"] = age
        data.pop("node_token", None)
        data.pop("shared_secret", None)
        return data

    @staticmethod
    def _row_to_task(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["options"] = json.loads(data.pop("options_json"))
        return data


def _bearer(headers) -> str | None:
    value = headers.get("Authorization") or ""
    if value.startswith("Bearer "):
        return value[len("Bearer ") :]
    return None


def make_hub_handler(store: HubStore, *, http_limits: HttpLimits = DEFAULT_HTTP_LIMITS):
    store.init_schema()

    class Handler(BaseHTTPRequestHandler):
        server_version = "HermesLinkHub/0.1"

        def log_message(self, format, *args):  # noqa: A002
            return

        def _json(self, status: int, data: dict):
            json_response(self, status, data)

        def _path(self) -> str:
            return urlparse(self.path).path

        def _read_body(self) -> bytes:
            return read_limited_body(self, http_limits)

        def _require_node(self) -> dict[str, Any] | None:
            node = store.node_for_token(_bearer(self.headers))
            if not node:
                self._json(401, {"error": "unauthorized"})
            return node

        def _require_node_or_signed(self, body: bytes) -> dict[str, Any] | None:
            node = store.node_for_token(_bearer(self.headers))
            if node:
                return node
            peer = self.headers.get(NODE_HEADER)
            found = store.node_with_secret(peer) if peer else None
            if found:
                assert peer is not None
                node, secret = found
                if verify_request_signature(secret, self.command, self._path(), body, dict(self.headers.items()), record_nonce=lambda nonce: store.record_nonce(peer, nonce)):
                    return node
            self._json(401, {"error": "unauthorized"})
            return None

        def _require_capability(self, node: dict[str, Any], capability: str) -> bool:
            """Check the calling node holds `capability`; write a 403 if not.

            Must be called AFTER _require_node/_require_node_or_signed (401
            case) and BEFORE any owner (from_node_id/to_node_id) check, so the
            ordering is: 401 -> 403 missing-capability -> 403/404 ownership.
            """
            granted = node.get("granted_capabilities")
            if not is_authorized(granted, capability):
                self._json(403, {"error": "missing capability", "capability": capability})
                return False
            return True

        def do_GET(self):
            if not negotiate_protocol_version(self):
                return
            path = self._path()
            if path == "/health":
                return self._json(200, {"ok": True, "service": "hermes-link-hub"})
            node = self._require_node()
            if not node:
                return
            if path == "/nodes":
                if not self._require_capability(node, "node.read"):
                    return
                return self._json(200, {"nodes": store.list_nodes()})
            if path == "/profiles":
                if not self._require_capability(node, "profiles.read"):
                    return
                return self._json(200, {"profiles": store.list_profiles()})
            if path.startswith("/nodes/") and path.endswith("/monitoring"):
                if not self._require_capability(node, "monitoring.read"):
                    return
                target_node_id = path[len("/nodes/") : -len("/monitoring")]
                resolved = store.resolve_node_id(target_node_id) or target_node_id
                target_node = store.get_node(resolved)
                if not target_node:
                    return self._json(404, {"error": "node not found"})
                record = store.get_node_observation(resolved)
                status = derive_status(online=bool(target_node.get("online")), observation=(record or {}).get("observation"))
                return self._json(
                    200,
                    {
                        "node_id": resolved,
                        "observation": (record or {}).get("observation"),
                        "observed_at": (record or {}).get("observed_at"),
                        "status": status,
                    },
                )
            if path.startswith("/tasks/"):
                if not self._require_capability(node, "tasks.read-own"):
                    return
                parts = path.strip("/").split("/")
                task = store.get_task(parts[1]) if len(parts) >= 2 else None
                if not task:
                    return self._json(404, {"error": "task not found"})
                if task["from_node_id"] != node["node_id"] and task["to_node_id"] != node["node_id"]:
                    return self._json(403, {"error": "forbidden"})
                return self._json(200, task)
            if path.startswith("/chat/"):
                if not self._require_capability(node, "tasks.read-own"):
                    return
                parts = path.strip("/").split("/")
                task = store.get_task(parts[1]) if len(parts) >= 2 else None
                if not task:
                    return self._json(404, {"error": "task not found"})
                if task["from_node_id"] != node["node_id"] and task["to_node_id"] != node["node_id"]:
                    return self._json(403, {"error": "forbidden"})
                return self._json(200, {"chat": task})
            if path.startswith("/release/operations/"):
                if not self._require_capability(node, "introspection.release"):
                    return
                operation_id = path.strip("/").split("/")[2]
                operation = store.get_release_operation(operation_id)
                if not operation:
                    return self._json(404, {"error": "operation not found"})
                if operation["requester_node_id"] != node["node_id"] and operation["target_node_id"] != node["node_id"]:
                    return self._json(403, {"error": "forbidden"})
                return self._json(200, operation)
            return self._json(404, {"error": "not found"})

        def do_POST(self):
            if not negotiate_protocol_version(self):
                return
            path = self._path()
            try:
                body = self._read_body()
            except HeaderTooLarge as exc:
                return self._json(431, {"error": str(exc)})
            except PayloadTooLarge as exc:
                return self._json(413, {"error": str(exc)})
            data = parse_json_body(body) if body else {}
            if path == "/enroll":
                node_id = data.get("node_id")
                token = data.get("token")
                if not isinstance(node_id, str) or not node_id:
                    return self._json(400, {"error": "node_id is required"})
                if not isinstance(token, str) or not token:
                    return self._json(400, {"error": "token is required"})
                ok, reason, token_row = store.consume_enrollment_token(token, node_id)
                if not ok:
                    return self._json(403, {"error": f"token {reason}"})
                aliases = (token_row or {}).get("aliases") or []
                shared_secret = data.get("shared_secret") if isinstance(data.get("shared_secret"), str) else None
                node_token = store.register_node(node_id, data.get("display_name") or node_id, data.get("base_url") or "poll://" + node_id, data.get("capabilities") or {}, aliases=aliases, shared_secret=shared_secret, granted_capabilities=[])
                node = store.node_for_token(node_token)
                response = {
                    "node": node,
                    "node_token": node_token,
                    "hub_node_id": "dave-link-hub",
                    "hub_display_name": "Dave Link Hub",
                    "hub_base_url": f"http://{self.headers.get('Host', '127.0.0.1:8770')}",
                    "trust_level": "hub",
                }
                if shared_secret:
                    response["shared_secret"] = shared_secret
                return self._json(200, response)
            node = self._require_node_or_signed(body)
            if not node:
                return
            if path == "/heartbeat":
                if not self._require_capability(node, "node.read"):
                    return
                observation = data.get("observation")
                if isinstance(observation, dict):
                    store.save_node_observation(node["node_id"], observation, utc_now())
                return self._json(200, {"ok": True, "node_id": node["node_id"]})
            if path == "/tasks":
                if not self._require_capability(node, "tasks.dispatch"):
                    return
                prompt = data.get("prompt")
                to_node_id = data.get("to_node_id")
                if not isinstance(prompt, str) or not prompt:
                    return self._json(400, {"error": "prompt is required"})
                if not isinstance(to_node_id, str) or not to_node_id:
                    return self._json(400, {"error": "to_node_id is required"})
                try:
                    check_prompt_size(prompt, http_limits)
                except PayloadTooLarge as exc:
                    return self._json(413, {"error": str(exc)})
                try:
                    task = store.create_task(node["node_id"], to_node_id, prompt, data.get("options") or {})
                except KeyError:
                    return self._json(404, {"error": "target node not found"})
                return self._json(200, task)
            if path == "/chat":
                if not self._require_capability(node, "development.dispatch"):
                    return
                target = data.get("target")
                prompt = data.get("message") or data.get("prompt")
                if not isinstance(target, str) or not target:
                    return self._json(400, {"error": "target is required"})
                if not isinstance(prompt, str) or not prompt:
                    return self._json(400, {"error": "message is required"})
                try:
                    check_prompt_size(prompt, http_limits)
                except PayloadTooLarge as exc:
                    return self._json(413, {"error": str(exc)})
                if target.startswith("link:"):
                    target_body = target[len("link:") :]
                    target_node, _, profile = target_body.partition("/")
                else:
                    target_node, profile = target, ""
                raw_options = data.get("options")
                options: dict[str, Any] = dict(raw_options) if isinstance(raw_options, dict) else {}
                if profile:
                    options.setdefault("profile", profile)
                try:
                    task = store.create_task(node["node_id"], target_node, prompt, options)
                except KeyError:
                    return self._json(404, {"error": "target node not found"})
                return self._json(200, {"chat": task})
            if path == "/tasks/claim" or path in {"/claim", "/worker", "/worker/next"}:
                if not self._require_capability(node, "development.dispatch"):
                    return
                lease_seconds = data.get("lease_seconds")
                if isinstance(lease_seconds, int) and lease_seconds > 0:
                    task = store.claim_task(node["node_id"], lease_seconds=lease_seconds)
                else:
                    task = store.claim_task(node["node_id"])
                return self._json(200, {"task": task})
            if path.startswith("/tasks/") and path.endswith("/cancel"):
                if not self._require_capability(node, "tasks.cancel-own"):
                    return
                task_id = path.strip("/").split("/")[1]
                result = store.cancel_task(task_id, node["node_id"])
                if not result:
                    return self._json(404, {"error": "task not found"})
                return self._json(200, result)
            if path.startswith("/chat/") and path.endswith("/cancel"):
                if not self._require_capability(node, "tasks.cancel-own"):
                    return
                parts = path.strip("/").split("/")
                task_id = parts[1] if len(parts) >= 2 else ""
                result = store.cancel_task(task_id, node["node_id"])
                if not result:
                    return self._json(404, {"error": "task not found"})
                return self._json(200, {"chat": result})
            if path.startswith("/tasks/") and path.endswith("/result"):
                if not self._require_capability(node, "development.dispatch"):
                    return
                stdout = data.get("stdout") or ""
                stderr = data.get("stderr") or ""
                try:
                    check_result_size(stdout, http_limits)
                    check_result_size(stderr, http_limits)
                except PayloadTooLarge as exc:
                    return self._json(413, {"error": str(exc)})
                task_id = path.strip("/").split("/")[1]
                lease_id = data.get("lease_id") if isinstance(data.get("lease_id"), str) else None
                try:
                    result = store.finish_task(task_id, node["node_id"], data.get("status") or "failed", data.get("exit_code"), stdout, stderr, lease_id=lease_id)
                except StaleLease:
                    return self._json(409, {"error": "stale lease"})
                if not result:
                    return self._json(404, {"error": "task not found"})
                return self._json(200, result)
            if path == "/release/operations":
                action = data.get("action")
                if action not in RELEASE_ACTIONS:
                    return self._json(400, {"error": "invalid action"})
                if not self._require_capability(node, RELEASE_ACTION_CAPABILITY[action]):
                    return
                target_node_id = data.get("target_node_id")
                if not isinstance(target_node_id, str) or not target_node_id:
                    return self._json(400, {"error": "target_node_id is required"})
                version = data.get("version")
                idempotency_key = data.get("idempotency_key") if isinstance(data.get("idempotency_key"), str) else None
                try:
                    operation = store.create_release_operation(node["node_id"], target_node_id, action, version=version, idempotency_key=idempotency_key)
                except KeyError:
                    return self._json(404, {"error": "target node not found"})
                except InvalidReleaseOperation as exc:
                    return self._json(400, {"error": str(exc)})
                return self._json(200, operation)
            if path == "/release/operations/claim":
                granted = node.get("granted_capabilities")
                if not any(is_authorized(granted, cap) for cap in ("release.check", "release.stage", "release.activate")):
                    return self._json(403, {"error": "missing capability", "capability": "release.check"})
                lease_seconds = data.get("lease_seconds")
                if isinstance(lease_seconds, int) and lease_seconds > 0:
                    operation = store.claim_release_operation(node["node_id"], granted, lease_seconds=lease_seconds)
                else:
                    operation = store.claim_release_operation(node["node_id"], granted)
                return self._json(200, {"operation": operation})
            if path.startswith("/release/operations/") and path.endswith("/approve"):
                if not self._require_capability(node, "release.activate"):
                    return
                operation_id = path.strip("/").split("/")[2]
                operation = store.approve_release_operation(operation_id, node["node_id"])
                if not operation:
                    return self._json(404, {"error": "operation not found"})
                return self._json(200, operation)
            if path.startswith("/release/operations/") and path.endswith("/result"):
                granted = node.get("granted_capabilities")
                if not any(is_authorized(granted, cap) for cap in ("release.check", "release.stage", "release.activate")):
                    return self._json(403, {"error": "missing capability", "capability": "release.check"})
                operation_id = path.strip("/").split("/")[2]
                stdout = data.get("stdout") or ""
                stderr = data.get("stderr") or ""
                try:
                    check_result_size(stdout, http_limits)
                    check_result_size(stderr, http_limits)
                except PayloadTooLarge as exc:
                    return self._json(413, {"error": str(exc)})
                lease_id = data.get("lease_id") if isinstance(data.get("lease_id"), str) else None
                try:
                    result = store.finish_release_operation(operation_id, node["node_id"], data.get("status") or "failed", data.get("exit_code"), stdout, stderr, lease_id=lease_id)
                except StaleReleaseOperationLease:
                    return self._json(409, {"error": "stale lease"})
                if not result:
                    return self._json(404, {"error": "operation not found"})
                return self._json(200, result)
            return self._json(404, {"error": "not found"})

    return Handler


def serve_hub(db_path: str | Path, host: str, port: int) -> None:
    store = HubStore(db_path)
    store.init_schema()
    server = HubHTTPServer((host, port), make_hub_handler(store))
    server.serve_forever()


def hub_json_request(method: str, url: str, data: dict | None = None, token: str | None = None, timeout: int = 30) -> dict:
    body = None if data is None else json.dumps(data, sort_keys=True).encode()
    headers: dict[str, str] = {PROTOCOL_VERSION_HEADER: str(PROTOCOL_VERSION)}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


# Slack added on top of max_timeout_seconds when requesting a claim lease, so a
# healthy task running right up against its own timeout is never recovered as
# abandoned out from under its still-working worker.
LEASE_TIMEOUT_SLACK_SECONDS = 120


def hub_worker_once(hub_url: str, node_token: str, max_timeout_seconds: int = 600, request_timeout_seconds: int = 30) -> bool:
    base_url = hub_url.rstrip("/")
    lease_seconds = max_timeout_seconds + LEASE_TIMEOUT_SLACK_SECONDS
    data = hub_json_request("POST", base_url + "/tasks/claim", {"lease_seconds": lease_seconds}, token=node_token, timeout=request_timeout_seconds)
    task = data.get("task")
    if not task:
        return False

    task_id = task["task_id"]
    lease_id = task.get("lease_id")

    def should_cancel() -> bool:
        try:
            current = hub_json_request("GET", base_url + f"/tasks/{task_id}", token=node_token, timeout=5)
        except Exception:
            return False
        return current.get("status") == "cancelled"

    result = run_hermes_task(
        task["prompt"],
        task.get("options") or {},
        max_timeout_seconds=max_timeout_seconds,
        should_cancel=should_cancel,
    )
    hub_json_request(
        "POST",
        base_url + f"/tasks/{task_id}/result",
        {"status": result.status, "exit_code": result.exit_code, "stdout": result.stdout, "stderr": result.stderr, "lease_id": lease_id},
        token=node_token,
        timeout=request_timeout_seconds,
    )
    return True


def release_worker_once(
    hub_url: str,
    node_token: str,
    update_script: str,
    prefix: str,
    timeout_seconds: int = 120,
    request_timeout_seconds: int = 30,
) -> bool:
    """Claim one release operation targeted at this node and execute it.

    `update_script`/`prefix` are this node's own locally configured
    retail_release settings (capabilities.monitoring.retail_release) -- never
    values carried on the wire -- so a claimed operation can only ever run the
    fixed argv release_ops.build_release_argv derives from its `action`,
    confined to this node's own configured prefix.
    """
    base_url = hub_url.rstrip("/")
    lease_seconds = timeout_seconds + LEASE_TIMEOUT_SLACK_SECONDS
    data = hub_json_request("POST", base_url + "/release/operations/claim", {"lease_seconds": lease_seconds}, token=node_token, timeout=request_timeout_seconds)
    operation = data.get("operation")
    if not operation:
        return False

    operation_id = operation["operation_id"]
    lease_id = operation.get("lease_id")
    try:
        execution = run_release_operation(update_script, prefix, operation["action"], version=operation.get("version"), timeout_seconds=timeout_seconds)
    except (ReleaseTargetOutsidePrefix, UnknownReleaseAction, InvalidReleaseVersion) as exc:
        execution = ReleaseOperationExecution("failed", None, "", sanitize_output(str(exc)))

    hub_json_request(
        "POST",
        base_url + f"/release/operations/{operation_id}/result",
        {"status": execution.status, "exit_code": execution.exit_code, "stdout": execution.stdout, "stderr": execution.stderr, "lease_id": lease_id},
        token=node_token,
        timeout=request_timeout_seconds,
    )
    return True


def release_worker_loop(
    hub_url: str,
    node_token: str,
    update_script: str,
    prefix: str,
    timeout_seconds: int = 120,
    poll_interval: float = 5.0,
    request_timeout_seconds: int = 30,
    max_backoff_seconds: float = 60.0,
    stop_event: threading.Event | None = None,
) -> None:
    stop_event = stop_event if stop_event is not None else threading.Event()
    backoff = poll_interval
    try:
        while not stop_event.is_set():
            try:
                did_work = release_worker_once(hub_url, node_token, update_script, prefix, timeout_seconds=timeout_seconds, request_timeout_seconds=request_timeout_seconds)
            except KeyboardInterrupt:
                return
            except Exception:
                _sleep_or_stop(_jittered(backoff), stop_event)
                backoff = min(backoff * 2, max_backoff_seconds)
                continue
            backoff = poll_interval
            if not did_work:
                _sleep_or_stop(poll_interval, stop_event)
    except KeyboardInterrupt:
        return


def _sleep_or_stop(seconds: float, stop_event: threading.Event) -> None:
    """Sleep up to `seconds`, waking early if `stop_event` is set."""
    stop_event.wait(timeout=max(0.0, seconds))


def _jittered(seconds: float) -> float:
    """Half-jitter: a random value in [seconds/2, seconds], so retries spread
    out instead of a thundering herd, without ever sleeping ~0s."""
    return seconds / 2 + random.uniform(0, seconds / 2)


def hub_worker_loop(
    hub_url: str,
    node_token: str,
    poll_interval: float = 2.0,
    max_timeout_seconds: int = 600,
    request_timeout_seconds: int = 30,
    max_backoff_seconds: float = 60.0,
    stop_event: threading.Event | None = None,
    observation_provider: Callable[[], dict[str, Any]] | None = None,
) -> None:
    stop_event = stop_event if stop_event is not None else threading.Event()
    backoff = poll_interval
    try:
        while not stop_event.is_set():
            try:
                did_work = hub_worker_once(hub_url, node_token, max_timeout_seconds=max_timeout_seconds, request_timeout_seconds=request_timeout_seconds)
            except KeyboardInterrupt:
                return
            except Exception:
                # DNS failures, TLS errors, HTTP errors, timeouts, etc. -- the
                # worker keeps polling instead of dying, backing off so a
                # persistently unreachable hub doesn't spin hot.
                _sleep_or_stop(_jittered(backoff), stop_event)
                backoff = min(backoff * 2, max_backoff_seconds)
                continue
            backoff = poll_interval
            if not did_work:
                heartbeat_body: dict[str, Any] = {}
                if observation_provider is not None:
                    try:
                        heartbeat_body["observation"] = observation_provider()
                    except Exception:
                        heartbeat_body = {}
                try:
                    hub_json_request("POST", hub_url.rstrip("/") + "/heartbeat", heartbeat_body, token=node_token, timeout=request_timeout_seconds)
                except KeyboardInterrupt:
                    return
                except Exception:
                    pass
                _sleep_or_stop(poll_interval, stop_event)
    except KeyboardInterrupt:
        return
