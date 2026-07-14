from __future__ import annotations

import json

from hermes_link.hub import HubHTTPServer, HubStore, make_hub_handler

from tests.test_cli import run_cli


def _start_hub(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    server = HubHTTPServer(("127.0.0.1", 0), make_hub_handler(store))
    import threading

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}", store


def _write_hub_config(home, hub_url, node_token, node_id):
    home.mkdir(parents=True, exist_ok=True)
    (home / "hub.json").write_text(json.dumps({"hub_url": hub_url, "node_token": node_token, "node_id": node_id}))


def test_release_status_requires_enrollment(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    result = run_cli("release", "status", "relop_nope", "--home", str(home))
    assert result.returncode == 2
    assert "run enroll first" in result.stderr


def test_release_run_requires_retail_release_configuration(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))
    result = run_cli("release", "run", "check", "--home", str(home))
    assert result.returncode == 2
    assert "retail_release" in result.stderr


def test_release_run_executes_locally_and_prints_json(tmp_path):
    home = tmp_path / "link-home"
    run_cli("init", "--node-id", "box-a", "--name", "Box A", "--home", str(home))

    prefix = tmp_path / "ellie-retail"
    prefix.mkdir()
    script = prefix / "update.sh"
    script.write_text("#!/usr/bin/env python3\nimport sys\nsys.stdout.write('{\"ok\": true}')\nsys.exit(0)\n")
    script.chmod(0o755)

    config_path = home / "config.json"
    config = json.loads(config_path.read_text())
    config["capabilities"]["monitoring"]["retail_release"] = {"enabled": True, "prefix": str(prefix), "update_script": str(script)}
    config_path.write_text(json.dumps(config))

    result = run_cli("release", "run", "check", "--home", str(home))
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["status"] == "succeeded"
    assert payload["exit_code"] == 0


def test_release_worker_once_reports_no_pending_operation(tmp_path):
    server, base, store = _start_hub(tmp_path)
    try:
        home = tmp_path / "link-home"
        run_cli("init", "--node-id", "retail-betty", "--name", "Retail Betty", "--home", str(home))
        token = store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {}, granted_capabilities=["release.check"])
        _write_hub_config(home, base, token, "retail-betty")

        prefix = tmp_path / "ellie-retail"
        prefix.mkdir()
        script = prefix / "update.sh"
        script.write_text("#!/usr/bin/env bash\nexit 0\n")
        script.chmod(0o755)
        config_path = home / "config.json"
        config = json.loads(config_path.read_text())
        config["capabilities"]["monitoring"]["retail_release"] = {"enabled": True, "prefix": str(prefix), "update_script": str(script)}
        config_path.write_text(json.dumps(config))

        result = run_cli("release", "worker", "--once", "--home", str(home))
        assert result.returncode == 0, result.stderr
        assert "no pending release operation" in result.stdout
    finally:
        server.shutdown()


def test_release_request_approve_status_end_to_end_via_cli(tmp_path):
    server, base, store = _start_hub(tmp_path)
    try:
        home = tmp_path / "link-home"
        run_cli("init", "--node-id", "operator", "--name", "Operator", "--home", str(home))
        store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {})
        token = store.register_node(
            "operator", "Operator", "poll://operator", {}, granted_capabilities=["release.activate", "introspection.release"]
        )
        _write_hub_config(home, base, token, "operator")

        request_result = run_cli("release", "request", "retail-betty", "activate", "--version", "v2026.07.14-1", "--home", str(home))
        assert request_result.returncode == 0, request_result.stderr
        created = json.loads(request_result.stdout)
        assert created["status"] == "awaiting_approval"

        approve_result = run_cli("release", "approve", created["operation_id"], "--home", str(home))
        assert approve_result.returncode == 0, approve_result.stderr
        approved = json.loads(approve_result.stdout)
        assert approved["status"] == "pending"

        status_result = run_cli("release", "status", created["operation_id"], "--home", str(home))
        assert status_result.returncode == 0, status_result.stderr
        fetched = json.loads(status_result.stdout)
        assert fetched["approval_state"] == "approved"
    finally:
        server.shutdown()
