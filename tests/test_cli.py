import json
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from hermes_link.hub import HubHTTPServer, HubStore, make_hub_handler


def run_cli(*args, env=None):
    return subprocess.run(
        [sys.executable, "-m", "hermes_link", *args],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        text=True,
        capture_output=True,
        timeout=10,
    )


def _start_hub(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    server = HubHTTPServer(("127.0.0.1", 0), make_hub_handler(store))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}", store


def test_worker_shuts_down_gracefully_on_sigterm(tmp_path):
    server, base, store = _start_hub(tmp_path)
    try:
        home = tmp_path / "link-home"
        init_result = run_cli("init", "--node-id", "worker-node", "--name", "Worker Node", "--home", str(home))
        assert init_result.returncode == 0, init_result.stderr

        token = store.create_enrollment_token("worker-node", ttl_seconds=300)["token"]
        enroll_result = run_cli("enroll", base, "--token", token, "--home", str(home))
        assert enroll_result.returncode == 0, enroll_result.stderr

        proc = subprocess.Popen(
            [sys.executable, "-m", "hermes_link", "--home", str(home), "worker", "--poll-interval", "0.2"],
            cwd=Path(__file__).resolve().parents[1],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            time.sleep(0.5)
            proc.send_signal(signal.SIGTERM)
            returncode = proc.wait(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

        assert returncode == 0, proc.stderr.read()
    finally:
        server.shutdown()


def test_module_help_mentions_hermes_link():
    result = run_cli("--help")
    assert result.returncode == 0
    assert "Hermes Link" in result.stdout
    for subcommand in ["init", "serve", "pair", "pair-token", "grant", "hub", "enroll", "worker", "hub-send", "hub-status", "revoke", "plugins", "mesh", "profiles", "nodes", "introspect", "files", "sessions", "update-check", "send", "status", "result", "maintenance", "monitoring", "hub-monitoring", "release"]:
        assert subcommand in result.stdout


def test_init_creates_config_and_nodes_lists_self(tmp_path):
    home = tmp_path / "link-home"
    result = run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    assert result.returncode == 0, result.stderr
    assert "box-a" in result.stdout

    config = json.loads((home / "config.json").read_text())
    assert config["node_id"] == "box-a"
    assert config["display_name"] == "Box A"
    assert config["capabilities"]["introspection"] is True
    assert "plugins" in config["capabilities"]["introspection_kinds"]

    nodes = run_cli("nodes", "--home", str(home))
    assert nodes.returncode == 0, nodes.stderr
    assert "box-a" in nodes.stdout


def test_global_home_before_subcommand_is_preserved(tmp_path):
    home = tmp_path / "link-home"
    result = run_cli("--home", str(home), "init", "--node-id", "box-a", "--name", "Box A")
    assert result.returncode == 0, result.stderr
    assert (home / "config.json").exists()

    nodes = run_cli("--home", str(home), "nodes")
    assert nodes.returncode == 0, nodes.stderr
    assert "box-a" in nodes.stdout


def test_pair_token_create_persists_token_with_ttl(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))

    result = run_cli("pair-token", "create", "--ttl", "300", "--home", str(home))
    assert result.returncode == 0, result.stderr
    token = result.stdout.strip()
    assert token

    from hermes_link.store import LinkStore

    row = LinkStore(home / "link.db").get_pairing_token(token)
    assert row is not None
    assert row["expires_at"]


def test_revoke_removes_pairing(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))

    from hermes_link.models import PairingRecord
    from hermes_link.store import LinkStore

    store = LinkStore(home / "link.db")
    store.upsert_pairing(PairingRecord("box-b", "http://127.0.0.1:8765", "secret", "dispatch"))
    result = run_cli("revoke", "box-b", "--home", str(home))
    assert result.returncode == 0, result.stderr
    assert store.get_pairing("box-b") is None


def test_grant_assigns_explicit_role_to_pairing(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))

    from hermes_link.authorization import BUNDLES
    from hermes_link.models import PairingRecord
    from hermes_link.store import LinkStore

    store = LinkStore(home / "link.db")
    store.upsert_pairing(PairingRecord("box-b", "http://127.0.0.1:8765", "secret", granted_capabilities=[]))
    result = run_cli("grant", "box-b", "--role", "retail-observer", "--home", str(home))
    assert result.returncode == 0, result.stderr
    pairing = store.get_pairing("box-b")
    assert pairing is not None
    assert set(pairing.granted_capabilities or []) == set(BUNDLES["retail-observer"])


def test_hub_grant_assigns_explicit_role_to_enrolled_node(tmp_path):
    home = tmp_path / "link-home"
    store = HubStore(home / "hub.db")
    store.init_schema()
    store.register_node("retail-betty", "Betty", "poll://retail-betty", granted_capabilities=[])

    result = run_cli("hub", "grant", "retail-betty", "--role", "release-operator", "--home", str(home))
    assert result.returncode == 0, result.stderr

    from hermes_link.authorization import BUNDLES

    assert set(store.get_granted_capabilities("retail-betty") or []) == set(BUNDLES["release-operator"])


def test_send_requires_known_paired_node(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    result = run_cli("send", "missing", "hello", "--home", str(home))
    assert result.returncode != 0
    assert "unknown paired node" in result.stderr.lower()


def test_plugins_requires_known_paired_node(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    result = run_cli("plugins", "missing", "--home", str(home))
    assert result.returncode != 0
    assert "unknown paired node" in result.stderr.lower()


def test_profiles_chat_rejects_non_link_profile_id(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    result = run_cli("profiles", "chat", "default", "hello", "--home", str(home))
    assert result.returncode != 0
    assert "remote profile id" in result.stderr.lower()


def test_profiles_chat_requires_known_paired_node(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    result = run_cli("profiles", "chat", "link:missing/default", "hello", "--home", str(home))
    assert result.returncode != 0
    assert "unknown paired node" in result.stderr.lower()


def _days_ago_iso(days: int) -> str:
    from datetime import datetime, timedelta, timezone

    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _seed_maintenance_rows(home: Path):
    from hermes_link.models import LinkTask
    from hermes_link.store import LinkStore

    store = LinkStore(home / "link.db")
    store.init_schema()
    with store._connect() as conn:
        conn.execute("insert into nonces(peer_node_id, nonce, seen_at) values (?, ?, ?)", ("node-b", "old-nonce", _days_ago_iso(10)))
    old_task = LinkTask(task_id="t-old", peer_node_id="node-b", prompt="p", status="succeeded", created_at=_days_ago_iso(60), finished_at=_days_ago_iso(60))
    active_task = LinkTask(task_id="t-active", peer_node_id="node-b", prompt="p", status="running", created_at=_days_ago_iso(60))
    store.create_task(old_task)
    store.create_task(active_task)
    with store._connect() as conn:
        conn.execute("insert into audit(at, event_type, summary, details_json) values (?, ?, ?, ?)", (_days_ago_iso(200), "old.event", "old", "{}"))
    return store


def test_maintenance_dry_run_reports_counts_and_deletes_nothing(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    store = _seed_maintenance_rows(home)

    result = run_cli("maintenance", "--json", "--home", str(home))
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["dry_run"] is True
    assert report["categories"]["direct_nonces"] == 1
    assert report["categories"]["tasks"] == 1
    assert report["categories"]["audit"] == 1

    assert store.get_task("t-old") is not None
    assert store.get_task("t-active") is not None
    assert len(store.list_audit(limit=10)) == 1


def test_maintenance_apply_deletes_only_prunable_rows(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    store = _seed_maintenance_rows(home)

    result = run_cli("maintenance", "--apply", "--json", "--home", str(home))
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["dry_run"] is False
    assert report["categories"]["direct_nonces"] == 1
    assert report["categories"]["tasks"] == 1
    assert report["categories"]["audit"] == 1

    assert store.get_task("t-old") is None
    assert store.get_task("t-active") is not None
    assert len(store.list_audit(limit=10)) == 0


def test_maintenance_human_report_lists_per_category_counts(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    _seed_maintenance_rows(home)

    result = run_cli("maintenance", "--home", str(home))
    assert result.returncode == 0, result.stderr
    assert "dry-run" in result.stdout.lower()
    assert "direct_nonces: 1" in result.stdout
    assert "tasks: 1" in result.stdout
    assert "audit: 1" in result.stdout


def test_maintenance_respects_configurable_retention_day_flags(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    _seed_maintenance_rows(home)

    # Audit row is 200 days old; a 365-day retention window must not prune it.
    result = run_cli("maintenance", "--json", "--audit-retention-days", "365", "--home", str(home))
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["categories"]["audit"] == 0


def test_maintenance_skips_hub_categories_without_creating_hub_db(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))

    result = run_cli("maintenance", "--json", "--home", str(home))
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["hub_present"] is False
    assert report["categories"]["hub_tasks"] == 0
    assert not (home / "hub.db").exists()


def test_monitoring_local_prints_json_and_errors_when_disabled(tmp_path):
    home = tmp_path / "link-home"
    init_result = run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    assert init_result.returncode == 0, init_result.stderr

    result = run_cli("monitoring", "--home", str(home))
    assert result.returncode == 2
    assert "monitoring disabled" in result.stderr


def test_monitoring_local_prints_observation_when_enabled(tmp_path):
    home = tmp_path / "link-home"
    init_result = run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    assert init_result.returncode == 0, init_result.stderr

    config_path = home / "config.json"
    config = json.loads(config_path.read_text())
    config["capabilities"]["monitoring"]["enabled"] = True
    config_path.write_text(json.dumps(config))

    result = run_cli("monitoring", "--home", str(home))
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["kind"] == "monitoring"


def test_monitoring_requires_known_paired_node(tmp_path):
    home = tmp_path / "link-home"
    init_result = run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    assert init_result.returncode == 0, init_result.stderr

    result = run_cli("monitoring", "unknown-node", "--home", str(home))
    assert result.returncode == 2
    assert "unknown paired node" in result.stderr


def test_hub_monitoring_requires_enrollment(tmp_path):
    home = tmp_path / "link-home"
    init_result = run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    assert init_result.returncode == 0, init_result.stderr

    result = run_cli("hub-monitoring", "some-node", "--home", str(home))
    assert result.returncode == 2
    assert "run enroll first" in result.stderr
