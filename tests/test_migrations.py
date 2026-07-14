from __future__ import annotations

import json
import sqlite3
import threading
import urllib.error
import urllib.request

import pytest

from hermes_link.migrations import (
    IncompatibleSchemaVersionError,
    Migration,
    apply_migrations,
    current_schema_version,
)
from hermes_link.protocol import PROTOCOL_VERSION, PROTOCOL_VERSION_HEADER, json_bytes
from hermes_link.hub import HubStore, HubHTTPServer, make_hub_handler


def _connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def test_apply_migrations_is_idempotent(tmp_path):
    conn = _connect(tmp_path / "m.db")
    migrations = [
        Migration(1, "base", sql="create table a(x integer);"),
        Migration(2, "more", sql="create table b(y integer);"),
    ]
    apply_migrations(conn, migrations)
    assert current_schema_version(conn) == 2
    first_rows = conn.execute("select version from schema_migrations order by version").fetchall()

    # Running again applies nothing new and must not error or duplicate ledger rows.
    apply_migrations(conn, migrations)
    second_rows = conn.execute("select version from schema_migrations order by version").fetchall()
    assert [r["version"] for r in first_rows] == [1, 2]
    assert [r["version"] for r in second_rows] == [1, 2]
    conn.close()


def test_migrations_run_in_order(tmp_path):
    conn = _connect(tmp_path / "order.db")
    applied: list[int] = []
    migrations = [
        Migration(3, "third", fn=lambda c: applied.append(3)),
        Migration(1, "first", fn=lambda c: applied.append(1)),
        Migration(2, "second", fn=lambda c: applied.append(2)),
    ]
    apply_migrations(conn, migrations)
    assert applied == [1, 2, 3]
    conn.close()


def test_failing_migration_is_transactional_and_leaves_prior_version(tmp_path):
    conn = _connect(tmp_path / "fail.db")
    migrations = [
        Migration(1, "base", sql="create table kept(x integer);"),
        # This migration creates a table then issues an invalid statement; the
        # whole migration must roll back, leaving no 'partial' table behind.
        Migration(2, "broken", sql="create table partial(x integer); create table partial(x integer);"),
    ]
    with pytest.raises(sqlite3.OperationalError):
        apply_migrations(conn, migrations)

    # Migration 1 stayed applied; migration 2 left no trace.
    assert current_schema_version(conn) == 1
    tables = {r["name"] for r in conn.execute("select name from sqlite_master where type='table'")}
    assert "kept" in tables
    assert "partial" not in tables
    assert conn.execute("select max(version) from schema_migrations").fetchone()[0] == 1
    conn.close()


def test_future_ledger_version_raises_clear_error(tmp_path):
    conn = _connect(tmp_path / "future.db")
    apply_migrations(conn, [Migration(1, "base", sql="create table a(x integer);")])
    # Simulate an old binary opening a database written by a newer one.
    conn.execute("insert into schema_migrations(version, applied_at) values (99, '2026-01-01T00:00:00Z')")
    conn.commit()
    with pytest.raises(IncompatibleSchemaVersionError):
        apply_migrations(conn, [Migration(1, "base", sql="create table a(x integer);")])
    conn.close()


def test_hubstore_migrates_v0_fixture_to_working_shared_secret(tmp_path):
    """A pre-migration hub.db with base tables but no shared_secret column and no
    ledger must migrate cleanly and end up with a usable shared_secret column."""
    db_path = tmp_path / "hub.db"
    raw = sqlite3.connect(db_path)
    raw.executescript(
        """
        create table nodes(
          node_id text primary key,
          display_name text not null,
          base_url text not null,
          capabilities_json text not null,
          node_token text not null unique,
          created_at text not null,
          updated_at text not null,
          last_seen_at text
        );
        create table aliases(alias text primary key, node_id text not null);
        create table enrollment_tokens(
          token text primary key, allowed_node_id text, aliases_json text not null,
          created_at text not null, expires_at text not null, used_at text
        );
        create table hub_tasks(
          task_id text primary key, from_node_id text not null, to_node_id text not null,
          prompt text not null, options_json text not null, status text not null,
          created_at text not null, claimed_at text, finished_at text, exit_code integer,
          stdout text not null default '', stderr text not null default ''
        );
        """
    )
    # A row that predates shared_secret.
    raw.execute(
        "insert into nodes(node_id, display_name, base_url, capabilities_json, node_token, created_at, updated_at) "
        "values ('old', 'Old', 'poll://old', '{}', 'tok-old', 't', 't')"
    )
    raw.commit()
    cols_before = {r[1] for r in raw.execute("pragma table_info(nodes)")}
    assert "shared_secret" not in cols_before
    raw.close()

    store = HubStore(db_path)
    store.init_schema()

    # shared_secret column now exists and is usable.
    token = store.register_node("newnode", "New", "poll://new", {}, shared_secret="s3cret")
    assert token
    found = store.node_with_secret("newnode")
    assert found is not None and found[1] == "s3cret"

    # Pre-existing row survived the migration.
    with store._connect() as conn:
        row = conn.execute("select node_id from nodes where node_id='old'").fetchone()
        assert row is not None
        cols_after = {r["name"] for r in conn.execute("pragma table_info(nodes)")}
    assert "shared_secret" in cols_after

    # Idempotent: a second init_schema does not error or duplicate anything.
    store.init_schema()
    with store._connect() as conn:
        versions = [r["version"] for r in conn.execute("select version from schema_migrations order by version")]
    assert versions == sorted(set(versions))
    assert versions[-1] >= 2


def test_json_response_carries_protocol_version():
    payload = json.loads(json_bytes({"ok": True}).decode())
    assert payload["protocol_version"] == PROTOCOL_VERSION
    assert PROTOCOL_VERSION == 1


def _start_hub(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    server = HubHTTPServer(("127.0.0.1", 0), make_hub_handler(store))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def test_newer_client_protocol_version_is_rejected_with_409(tmp_path):
    server, base = _start_hub(tmp_path)
    try:
        req = urllib.request.Request(
            base + "/health",
            method="GET",
            headers={PROTOCOL_VERSION_HEADER: str(PROTOCOL_VERSION + 1)},
        )
        try:
            urllib.request.urlopen(req, timeout=10)
        except urllib.error.HTTPError as exc:
            assert exc.code == 409
            body = json.loads(exc.read().decode())
            assert body["error"] == "incompatible protocol version"
            assert body["server_protocol_version"] == PROTOCOL_VERSION
            assert body["client_protocol_version"] == PROTOCOL_VERSION + 1
            assert body["protocol_version"] == PROTOCOL_VERSION
        else:
            raise AssertionError("expected 409 for newer client protocol version")

        # A request without the header (or with an equal version) still works.
        ok = urllib.request.urlopen(urllib.request.Request(base + "/health", method="GET"), timeout=10)
        assert ok.status == 200
    finally:
        server.shutdown()
