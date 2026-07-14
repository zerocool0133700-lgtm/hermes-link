from __future__ import annotations

from datetime import datetime, timedelta, timezone

from hermes_link.config import LinkConfig, default_capabilities, resolve_paths, save_config
from hermes_link.hub import HubStore
from hermes_link.models import FileRecord, LinkTask
from hermes_link.retention import RetentionConfig, run_retention
from hermes_link.store import LinkStore


def _days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _init_node(tmp_path):
    paths = resolve_paths(tmp_path / "home")
    save_config(paths, LinkConfig("box-a", "Box A", "http://127.0.0.1:8765", default_capabilities()))
    store = LinkStore(paths.db_path)
    store.init_schema()
    return paths, store


def _seed_prunable_rows(store: LinkStore) -> None:
    with store._connect() as conn:
        conn.execute("insert into nonces(peer_node_id, nonce, seen_at) values (?, ?, ?)", ("node-b", "old-nonce", _days_ago(10)))
    task = LinkTask(task_id="t-old", peer_node_id="node-b", prompt="p", status="succeeded", created_at=_days_ago(60), finished_at=_days_ago(60))
    store.create_task(task)
    with store._connect() as conn:
        conn.execute("insert into audit(at, event_type, summary, details_json) values (?, ?, ?, ?)", (_days_ago(200), "old.event", "old", "{}"))


def test_run_retention_dry_run_reports_counts_without_deleting_anything(tmp_path):
    paths, store = _init_node(tmp_path)
    _seed_prunable_rows(store)

    report = run_retention(paths, RetentionConfig(), dry_run=True)

    assert report["dry_run"] is True
    categories = report["categories"]
    assert categories["direct_nonces"] == 1
    assert categories["tasks"] == 1
    assert categories["audit"] == 1

    # Nothing was actually deleted.
    with store._connect() as conn:
        assert conn.execute("select count(*) from nonces").fetchone()[0] == 1
    assert store.get_task("t-old") is not None
    assert len(store.list_audit(limit=50)) == 1


def test_run_retention_apply_deletes_pruned_rows_but_keeps_active_state(tmp_path):
    paths, store = _init_node(tmp_path)
    _seed_prunable_rows(store)

    active_task = LinkTask(task_id="t-active", peer_node_id="node-b", prompt="p", status="running", created_at=_days_ago(60))
    store.create_task(active_task)

    report = run_retention(paths, RetentionConfig(), dry_run=False)

    assert report["dry_run"] is False
    assert report["categories"]["direct_nonces"] == 1
    assert report["categories"]["tasks"] == 1
    assert report["categories"]["audit"] == 1

    with store._connect() as conn:
        assert conn.execute("select count(*) from nonces").fetchone()[0] == 0
    assert store.get_task("t-old") is None
    assert store.get_task("t-active") is not None
    assert len(store.list_audit(limit=50)) == 0


def test_run_retention_skips_hub_categories_when_hub_db_absent_and_does_not_create_one(tmp_path):
    paths, store = _init_node(tmp_path)

    report = run_retention(paths, RetentionConfig(), dry_run=True)

    assert report["hub_present"] is False
    assert report["categories"]["hub_nonces"] == 0
    assert report["categories"]["enrollment_tokens"] == 0
    assert report["categories"]["hub_tasks"] == 0
    assert not (paths.link_home / "hub.db").exists()


def test_run_retention_includes_hub_categories_when_hub_db_present(tmp_path):
    paths, store = _init_node(tmp_path)
    hub_store = HubStore(paths.link_home / "hub.db")
    hub_store.init_schema()
    with hub_store._connect() as conn:
        conn.execute("insert into nonces(node_id, nonce, seen_at) values (?, ?, ?)", ("node-a", "old", _days_ago(10)))

    report = run_retention(paths, RetentionConfig(), dry_run=True)

    assert report["hub_present"] is True
    assert report["categories"]["hub_nonces"] == 1


def test_run_retention_prunes_orphaned_staged_files_using_configured_staging_dir(tmp_path):
    paths, store = _init_node(tmp_path)
    staging_dir = paths.link_home / "files" / "incoming"
    staging_dir.mkdir(parents=True)

    referenced = staging_dir / "f-ref_referenced.bin"
    referenced.write_bytes(b"data")
    store.create_file(FileRecord(file_id="f-ref", peer_node_id="node-b", filename="referenced.bin", stored_path=str(referenced), size_bytes=4, sha256="x"))

    orphan = staging_dir / "orphan.bin"
    orphan.write_bytes(b"data")
    import os
    import time

    old_ts = time.time() - 7200
    os.utime(orphan, (old_ts, old_ts))

    report = run_retention(paths, RetentionConfig(orphan_file_min_age_hours=1), dry_run=False)

    assert report["categories"]["orphaned_staged_files"] == 1
    assert not orphan.exists()
    assert referenced.exists()
