from datetime import datetime, timedelta, timezone
import os
import time

from hermes_link.models import FileRecord, LinkTask, NodeRecord, PairingRecord
from hermes_link.store import LinkStore


def _iso(seconds_ago: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _days_ago(days: int) -> str:
    return _iso(days * 86400)


def test_store_roundtrips_nodes_pairings_tasks_and_audit(tmp_path):
    store = LinkStore(tmp_path / "link.db")
    store.init_schema()

    node = NodeRecord("node-a", "Node A", "http://127.0.0.1:8765", {"profiles": ["default"]})
    store.upsert_node(node)
    assert store.get_node("node-a").display_name == "Node A"

    pairing = PairingRecord("node-b", "http://127.0.0.1:8766", "secret", "dispatch")
    store.upsert_pairing(pairing)
    assert store.get_pairing("node-b").shared_secret == "secret"

    task = LinkTask.new(peer_node_id="node-b", prompt="hello", options={"timeout_seconds": 3})
    store.create_task(task)
    loaded = store.get_task(task.task_id)
    assert loaded.status == "queued"
    assert loaded.options["timeout_seconds"] == 3

    store.update_task(task.task_id, status="succeeded", stdout="ok", exit_code=0)
    assert store.get_task(task.task_id).stdout == "ok"

    store.add_audit("task.succeeded", peer_node_id="node-b", task_id=task.task_id, summary="ok", details={"safe": True})
    events = store.list_audit(limit=5)
    assert events[0]["event_type"] == "task.succeeded"


def test_nonce_insert_is_one_time(tmp_path):
    store = LinkStore(tmp_path / "link.db")
    store.init_schema()
    assert store.record_nonce("node-b", "nonce-1") is True
    assert store.record_nonce("node-b", "nonce-1") is False


def test_pairing_granted_capabilities_round_trips_none_empty_and_list(tmp_path):
    store = LinkStore(tmp_path / "link.db")
    store.init_schema()

    # None (default/omitted) round-trips as None and is denied by authorization.
    store.upsert_pairing(PairingRecord("legacy-peer", "http://127.0.0.1:8766", "secret"))
    assert store.get_pairing("legacy-peer").granted_capabilities is None

    # Explicit empty list round-trips as [] -- also default-deny -- while
    # preserving the stored representation.
    store.upsert_pairing(PairingRecord("denied-peer", "http://127.0.0.1:8767", "secret", granted_capabilities=[]))
    assert store.get_pairing("denied-peer").granted_capabilities == []

    # Non-empty list round-trips intact.
    store.upsert_pairing(PairingRecord("scoped-peer", "http://127.0.0.1:8768", "secret", granted_capabilities=["node.read", "profiles.read"]))
    assert store.get_pairing("scoped-peer").granted_capabilities == ["node.read", "profiles.read"]

    assert store.set_pairing_granted_capabilities("legacy-peer", ["profiles.read", "node.read", "node.read"])
    granted_pairing = store.get_pairing("legacy-peer")
    assert granted_pairing is not None
    assert granted_pairing.granted_capabilities == ["node.read", "profiles.read"]


def test_prune_nonces_deletes_only_rows_older_than_cutoff_and_respects_dry_run(tmp_path):
    store = LinkStore(tmp_path / "link.db")
    store.init_schema()
    with store._connect() as conn:
        conn.execute("insert into nonces(peer_node_id, nonce, seen_at) values (?, ?, ?)", ("node-b", "old-nonce", _days_ago(10)))
        conn.execute("insert into nonces(peer_node_id, nonce, seen_at) values (?, ?, ?)", ("node-b", "new-nonce", _days_ago(0)))

    assert store.prune_nonces(older_than_days=7, dry_run=True) == 1
    with store._connect() as conn:
        assert conn.execute("select count(*) from nonces").fetchone()[0] == 2

    assert store.prune_nonces(older_than_days=7, dry_run=False) == 1
    with store._connect() as conn:
        remaining = {row["nonce"] for row in conn.execute("select nonce from nonces").fetchall()}
    assert remaining == {"new-nonce"}


def test_prune_pairing_tokens_removes_expired_and_used_but_keeps_active(tmp_path):
    from hermes_link.secrets import hash_token

    store = LinkStore(tmp_path / "link.db")
    store.init_schema()
    with store._connect() as conn:
        # Expired long ago -- prunable.
        conn.execute(
            "insert into pairing_tokens(token, created_at, expires_at, used_at) values (?, ?, ?, null)",
            (hash_token("expired-old"), _days_ago(20), _days_ago(10)),
        )
        # Used long ago -- prunable even though its TTL window itself was short.
        conn.execute(
            "insert into pairing_tokens(token, created_at, expires_at, used_at) values (?, ?, ?, ?)",
            (hash_token("used-old"), _days_ago(20), _days_ago(19), _days_ago(10)),
        )
        # Still active: unexpired and unused -- must never be pruned.
        conn.execute(
            "insert into pairing_tokens(token, created_at, expires_at, used_at) values (?, ?, ?, null)",
            (hash_token("active"), _days_ago(1), _iso(-3600)),
        )

    assert store.prune_pairing_tokens(older_than_days=7, dry_run=True) == 2
    assert store.get_pairing_token("active") is not None

    assert store.prune_pairing_tokens(older_than_days=7, dry_run=False) == 2
    assert store.get_pairing_token("expired-old") is None
    assert store.get_pairing_token("used-old") is None
    assert store.get_pairing_token("active") is not None


def test_prune_tasks_removes_only_terminal_tasks_older_than_cutoff(tmp_path):
    store = LinkStore(tmp_path / "link.db")
    store.init_schema()

    old_done = LinkTask(task_id="t-old-done", peer_node_id="node-b", prompt="p", status="succeeded", created_at=_days_ago(60), finished_at=_days_ago(60))
    new_done = LinkTask(task_id="t-new-done", peer_node_id="node-b", prompt="p", status="failed", created_at=_days_ago(1), finished_at=_days_ago(1))
    old_running = LinkTask(task_id="t-old-running", peer_node_id="node-b", prompt="p", status="running", created_at=_days_ago(60))
    old_queued = LinkTask(task_id="t-old-queued", peer_node_id="node-b", prompt="p", status="queued", created_at=_days_ago(60))
    for task in (old_done, new_done, old_running, old_queued):
        store.create_task(task)

    assert store.prune_tasks(older_than_days=30, dry_run=True) == 1
    assert store.prune_tasks(older_than_days=30, dry_run=False) == 1

    assert store.get_task("t-old-done") is None
    assert store.get_task("t-new-done") is not None
    assert store.get_task("t-old-running") is not None
    assert store.get_task("t-old-queued") is not None


def test_prune_audit_removes_only_rows_older_than_cutoff(tmp_path):
    store = LinkStore(tmp_path / "link.db")
    store.init_schema()
    with store._connect() as conn:
        conn.execute("insert into audit(at, event_type, summary, details_json) values (?, ?, ?, ?)", (_days_ago(100), "old.event", "old", "{}"))
        conn.execute("insert into audit(at, event_type, summary, details_json) values (?, ?, ?, ?)", (_days_ago(1), "new.event", "new", "{}"))

    assert store.prune_audit(older_than_days=90, dry_run=True) == 1
    assert store.prune_audit(older_than_days=90, dry_run=False) == 1

    events = {row["event_type"] for row in store.list_audit(limit=50)}
    assert events == {"new.event"}


def test_prune_file_records_removes_old_record_and_tolerates_missing_backing_file(tmp_path):
    store = LinkStore(tmp_path / "link.db")
    store.init_schema()

    present = tmp_path / "present.bin"
    present.write_bytes(b"data")
    already_gone = tmp_path / "already-gone.bin"  # never created on disk
    kept = tmp_path / "kept.bin"
    kept.write_bytes(b"data")

    old_with_file = FileRecord(file_id="f-old", peer_node_id="node-b", filename="present.bin", stored_path=str(present), size_bytes=4, sha256="x", created_at=_days_ago(60))
    old_missing_file = FileRecord(file_id="f-old-missing", peer_node_id="node-b", filename="gone.bin", stored_path=str(already_gone), size_bytes=0, sha256="y", created_at=_days_ago(60))
    new_file = FileRecord(file_id="f-new", peer_node_id="node-b", filename="kept.bin", stored_path=str(kept), size_bytes=4, sha256="x", created_at=_days_ago(1))
    for record in (old_with_file, old_missing_file, new_file):
        store.create_file(record)

    assert store.prune_file_records(older_than_days=30, dry_run=True) == 2
    assert present.exists()

    assert store.prune_file_records(older_than_days=30, dry_run=False) == 2
    assert store.get_file("f-old") is None
    assert store.get_file("f-old-missing") is None
    assert store.get_file("f-new") is not None
    assert not present.exists()
    assert kept.exists()


def test_prune_orphaned_staged_files_removes_unreferenced_but_keeps_referenced_and_fresh(tmp_path):
    store = LinkStore(tmp_path / "link.db")
    store.init_schema()

    staging_dir = tmp_path / "files" / "incoming"
    staging_dir.mkdir(parents=True)

    referenced = staging_dir / "f-ref_referenced.bin"
    referenced.write_bytes(b"data")
    store.create_file(FileRecord(file_id="f-ref", peer_node_id="node-b", filename="referenced.bin", stored_path=str(referenced), size_bytes=4, sha256="x"))

    orphan_old = staging_dir / "orphan-old.bin"
    orphan_old.write_bytes(b"data")
    old_ts = time.time() - 7200
    os.utime(orphan_old, (old_ts, old_ts))

    orphan_fresh = staging_dir / "orphan-fresh.bin"
    orphan_fresh.write_bytes(b"data")

    assert store.prune_orphaned_staged_files([staging_dir], min_age_seconds=3600, dry_run=True) == 1
    assert orphan_old.exists()

    assert store.prune_orphaned_staged_files([staging_dir], min_age_seconds=3600, dry_run=False) == 1
    assert not orphan_old.exists()
    assert orphan_fresh.exists()
    assert referenced.exists()


def test_prune_orphaned_staged_files_handles_missing_staging_dir(tmp_path):
    store = LinkStore(tmp_path / "link.db")
    store.init_schema()
    assert store.prune_orphaned_staged_files([tmp_path / "does-not-exist"], min_age_seconds=0, dry_run=False) == 0


def test_monitoring_observation_round_trips_latest_only(tmp_path):
    store = LinkStore(tmp_path / "link.db")
    store.init_schema()
    assert store.get_monitoring_observation() is None

    store.save_monitoring_observation({"kind": "monitoring", "host": {}}, observed_at="2026-07-14T00:00:00Z")
    record = store.get_monitoring_observation()
    assert record == {"observation": {"kind": "monitoring", "host": {}}, "observed_at": "2026-07-14T00:00:00Z"}

    store.save_monitoring_observation({"kind": "monitoring", "host": {"uptime_seconds": 5}}, observed_at="2026-07-14T00:05:00Z")
    record = store.get_monitoring_observation()
    assert record["observation"]["host"]["uptime_seconds"] == 5
    assert record["observed_at"] == "2026-07-14T00:05:00Z"
