import json
import stat
import threading
import time
import urllib.error
import urllib.request

from hermes_link.authorization import CAPABILITIES
from hermes_link.config import LinkConfig, LinkPaths, save_config
from hermes_link.crypto import sign_request
from hermes_link.models import PairingRecord
from hermes_link.server import LinkHTTPServer, make_handler
from hermes_link.store import LinkStore


def start_server(tmp_path, monkeypatch, **handler_options):
    fake = tmp_path / "hermes"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "if sys.argv[1:4] == ['plugins', 'list', '--json']:\n"
        "    print(json.dumps([{'name': 'honcho'}, {'name': 'spotify'}]))\n"
        "elif sys.argv[1:3] == ['plugins', 'list']:\n"
        "    print('honcho\\nspotify')\n"
        "elif sys.argv[1:3] == ['sessions', 'list']:\n"
        "    print('20260610_abc Good morning session')\n"
        "elif '--resume' in sys.argv:\n"
        "    print('resumed:' + sys.argv[sys.argv.index('--resume') + 1] + ':' + sys.argv[-1])\n"
        "elif '--profile' in sys.argv:\n"
        "    print('profile:' + sys.argv[sys.argv.index('--profile') + 1] + ':' + sys.argv[-1])\n"
        "else:\n"
        "    print('remote ok:' + sys.argv[-1])\n"
    )
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("HERMES_LINK_HERMES_BIN", str(fake))

    paths = LinkPaths(tmp_path, tmp_path / "link.db", tmp_path / "config.json")
    config = LinkConfig("box-b", "Box B", "http://127.0.0.1:0", {"profiles": ["default"], "max_task_seconds": 5})
    save_config(paths, config)
    store = LinkStore(paths.db_path)
    store.init_schema()
    store.upsert_pairing(
        PairingRecord("box-a", "http://127.0.0.1:9999", "secret", "dispatch", granted_capabilities=sorted(CAPABILITIES))
    )
    handler = make_handler(paths, config, store, **handler_options)
    server = LinkHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def request(method, url, body=None, headers=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, json.loads(resp.read().decode())


def signed_headers(method, path, body=b""):
    return sign_request("box-a", "secret", method, path, body)


def test_health_and_self_endpoints(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    try:
        status, data = request("GET", base + "/health")
        assert status == 200
        assert data["ok"] is True
        assert data["service"] == "hermes-link"
        assert data["link_version"] == "0.1.0"
        status, data = request("GET", base + "/nodes/self")
        assert data["node_id"] == "box-b"
        assert "plugins" not in data
    finally:
        server.shutdown()


def test_signed_task_lifecycle(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    try:
        body = {"prompt": "hello remote", "options": {"timeout_seconds": 5}}
        raw = json.dumps(body).encode()
        status, task = request("POST", base + "/tasks", body, signed_headers("POST", "/tasks", raw))
        assert status == 200
        task_id = task["task_id"]

        deadline = time.time() + 5
        while time.time() < deadline:
            status, meta = request("GET", base + f"/tasks/{task_id}", headers=signed_headers("GET", f"/tasks/{task_id}"))
            if meta["status"] in {"succeeded", "failed", "timed_out"}:
                break
            time.sleep(0.05)
        status, result = request("GET", base + f"/tasks/{task_id}/result", headers=signed_headers("GET", f"/tasks/{task_id}/result"))
        assert result["status"] == "succeeded"
        assert "remote ok:hello remote" in result["stdout"]
    finally:
        server.shutdown()


def test_unsigned_task_is_rejected(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    try:
        try:
            request("POST", base + "/tasks", {"prompt": "nope"})
        except urllib.error.HTTPError as exc:
            assert exc.code == 401
        else:
            raise AssertionError("unsigned task should fail")
    finally:
        server.shutdown()


def test_pair_start_is_disabled_by_default(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    try:
        try:
            request("POST", base + "/pair/start", {})
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
        else:
            raise AssertionError("pair/start should be disabled by default")
    finally:
        server.shutdown()


def test_pair_start_can_be_enabled_with_ttl(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch, pairing_enabled=True, pairing_token_ttl_seconds=300)
    try:
        status, data = request("POST", base + "/pair/start", {})
        assert status == 200
        assert data["pairing_token"]
        token_row = LinkStore(tmp_path / "link.db").get_pairing_token(data["pairing_token"])
        assert token_row is not None
        assert token_row["expires_at"]
    finally:
        server.shutdown()


def test_pair_complete_rejects_expired_token_and_audits(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    store = LinkStore(tmp_path / "link.db")
    store.create_pairing_token("expired", ttl_seconds=-1)
    try:
        body = {"pairing_token": "expired", "node_id": "new-box", "base_url": "http://127.0.0.1:9998"}
        try:
            request("POST", base + "/pair/complete", body)
        except urllib.error.HTTPError as exc:
            assert exc.code == 401
        else:
            raise AssertionError("expired token should fail")
        audit = store.list_audit()
        assert any(row["event_type"] == "pair.token_expired" for row in audit)
    finally:
        server.shutdown()


def test_pair_complete_enforces_allowed_peer_nodes(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch, allowed_pair_nodes={"allowed-box"})
    store = LinkStore(tmp_path / "link.db")
    store.create_pairing_token("token", ttl_seconds=300)
    try:
        body = {"pairing_token": "token", "node_id": "blocked-box", "base_url": "http://127.0.0.1:9998"}
        try:
            request("POST", base + "/pair/complete", body)
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
        else:
            raise AssertionError("unexpected peer should fail")
    finally:
        server.shutdown()


def test_signed_plugins_introspection(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    try:
        status, data = request("GET", base + "/introspect/plugins", headers=signed_headers("GET", "/introspect/plugins"))
        assert status == 200
        assert data["kind"] == "plugins"
        assert data["format"] == "json"
        assert {plugin["name"] for plugin in data["plugins"]} == {"honcho", "spotify"}
    finally:
        server.shutdown()


def test_unsigned_plugins_introspection_is_rejected(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    try:
        try:
            request("GET", base + "/introspect/plugins")
        except urllib.error.HTTPError as exc:
            assert exc.code == 401
        else:
            raise AssertionError("unsigned introspection should fail")
    finally:
        server.shutdown()


def test_signed_mesh_nodes_returns_known_nodes(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    store = LinkStore(tmp_path / "link.db")
    from hermes_link.models import NodeRecord

    store.upsert_node(NodeRecord("vps-link", "VPS Link", "https://vps-link.ellie-labs.dev", {"role": "rendezvous"}))
    try:
        status, data = request("GET", base + "/mesh/nodes", headers=signed_headers("GET", "/mesh/nodes"))
        assert status == 200
        nodes = {node["node_id"]: node for node in data["nodes"]}
        assert nodes["box-b"]["relationship"] == "self"
        assert nodes["box-a"]["relationship"] == "direct"
        assert nodes["vps-link"]["relationship"] == "known"
        assert nodes["vps-link"]["base_url"] == "https://vps-link.ellie-labs.dev"
    finally:
        server.shutdown()


def test_signed_profiles_endpoint_lists_remote_profiles(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    try:
        status, data = request("GET", base + "/profiles", headers=signed_headers("GET", "/profiles"))
        assert status == 200
        assert data["kind"] == "profiles"
        assert data["node_id"] == "box-b"
        assert data["profiles"] == [
            {
                "remote_profile_id": "link:box-b/default",
                "node_id": "box-b",
                "node_display_name": "Box B",
                "profile": "default",
                "display_name": "Box B / default",
                "capabilities": {"chat": True, "sessions": False, "files": False},
            }
        ]
    finally:
        server.shutdown()


def test_unsigned_mesh_nodes_is_rejected(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    try:
        try:
            request("GET", base + "/mesh/nodes")
        except urllib.error.HTTPError as exc:
            assert exc.code == 401
        else:
            raise AssertionError("unsigned mesh inventory should fail")
    finally:
        server.shutdown()


def test_unsigned_profiles_endpoint_is_rejected(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    try:
        try:
            request("GET", base + "/profiles")
        except urllib.error.HTTPError as exc:
            assert exc.code == 401
        else:
            raise AssertionError("unsigned profile discovery should fail")
    finally:
        server.shutdown()


def test_cross_peer_cannot_read_other_peers_task_or_result(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    store = LinkStore(tmp_path / "link.db")
    store.upsert_pairing(
        PairingRecord("box-c", "http://127.0.0.1:9998", "secret-c", "dispatch", granted_capabilities=["tasks.read-own"])
    )
    try:
        body = {"prompt": "hello remote", "options": {"timeout_seconds": 5}}
        raw = json.dumps(body).encode()
        status, task = request("POST", base + "/tasks", body, signed_headers("POST", "/tasks", raw))
        assert status == 200
        task_id = task["task_id"]

        deadline = time.time() + 5
        while time.time() < deadline:
            status, meta = request("GET", base + f"/tasks/{task_id}", headers=signed_headers("GET", f"/tasks/{task_id}"))
            if meta["status"] in {"succeeded", "failed", "timed_out"}:
                break
            time.sleep(0.05)

        # owner (box-a) can still read its own task and result
        status, meta = request("GET", base + f"/tasks/{task_id}", headers=signed_headers("GET", f"/tasks/{task_id}"))
        assert status == 200
        status, result = request("GET", base + f"/tasks/{task_id}/result", headers=signed_headers("GET", f"/tasks/{task_id}/result"))
        assert status == 200
        assert result["status"] == "succeeded"

        # box-c (a second, independently paired peer) must be forbidden from A's task
        other_task_headers = sign_request("box-c", "secret-c", "GET", f"/tasks/{task_id}", b"")
        try:
            request("GET", base + f"/tasks/{task_id}", headers=other_task_headers)
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
        else:
            raise AssertionError("cross-peer task read should be forbidden")

        other_result_headers = sign_request("box-c", "secret-c", "GET", f"/tasks/{task_id}/result", b"")
        try:
            request("GET", base + f"/tasks/{task_id}/result", headers=other_result_headers)
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
        else:
            raise AssertionError("cross-peer task result read should be forbidden")

        # a genuinely nonexistent task id stays 404 (distinct from 403) for both peers
        try:
            request("GET", base + "/tasks/does-not-exist", headers=signed_headers("GET", "/tasks/does-not-exist"))
        except urllib.error.HTTPError as exc:
            assert exc.code == 404
        else:
            raise AssertionError("nonexistent task should 404 for owner peer")

        nonexistent_other_headers = sign_request("box-c", "secret-c", "GET", "/tasks/does-not-exist", b"")
        try:
            request("GET", base + "/tasks/does-not-exist", headers=nonexistent_other_headers)
        except urllib.error.HTTPError as exc:
            assert exc.code == 404
        else:
            raise AssertionError("nonexistent task should 404 for other peer too")
    finally:
        server.shutdown()


def test_task_can_target_remote_profile(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    try:
        body = {"prompt": "hello profile", "options": {"profile": "voice", "timeout_seconds": 5}}
        raw = json.dumps(body).encode()
        status, task = request("POST", base + "/tasks", body, signed_headers("POST", "/tasks", raw))
        assert status == 200
        task_id = task["task_id"]

        deadline = time.time() + 5
        while time.time() < deadline:
            _status, meta = request("GET", base + f"/tasks/{task_id}", headers=signed_headers("GET", f"/tasks/{task_id}"))
            if meta["status"] in {"succeeded", "failed", "timed_out"}:
                break
            time.sleep(0.05)
        _status, result = request("GET", base + f"/tasks/{task_id}/result", headers=signed_headers("GET", f"/tasks/{task_id}/result"))
        assert result["status"] == "succeeded"
        assert "profile:voice:hello profile" in result["stdout"]
    finally:
        server.shutdown()


def test_oversized_body_is_rejected_with_413(tmp_path, monkeypatch):
    from hermes_link.http_limits import HttpLimits

    server, base = start_server(tmp_path, monkeypatch, http_limits=HttpLimits(max_body_bytes=64))
    try:
        body = {"prompt": "x" * 200, "options": {}}
        raw = json.dumps(body).encode()
        try:
            request("POST", base + "/tasks", body, signed_headers("POST", "/tasks", raw))
        except urllib.error.HTTPError as exc:
            assert exc.code == 413
        else:
            raise AssertionError("oversized body should be rejected with 413")
    finally:
        server.shutdown()


def test_oversized_prompt_is_rejected_with_413(tmp_path, monkeypatch):
    from hermes_link.http_limits import HttpLimits

    server, base = start_server(tmp_path, monkeypatch, http_limits=HttpLimits(max_prompt_bytes=8))
    try:
        body = {"prompt": "way too long for the configured limit", "options": {}}
        raw = json.dumps(body).encode()
        try:
            request("POST", base + "/tasks", body, signed_headers("POST", "/tasks", raw))
        except urllib.error.HTTPError as exc:
            assert exc.code == 413
        else:
            raise AssertionError("oversized prompt should be rejected with 413")
    finally:
        server.shutdown()


def test_oversized_file_encoded_payload_is_rejected_with_413(tmp_path, monkeypatch):
    import base64

    from hermes_link.http_limits import HttpLimits

    server, base = start_server(tmp_path, monkeypatch, http_limits=HttpLimits(max_file_encoded_bytes=32))
    try:
        content_b64 = base64.b64encode(b"x" * 1000).decode()
        body = {"filename": "big.bin", "content_base64": content_b64}
        raw = json.dumps(body).encode()
        try:
            request("POST", base + "/files", body, signed_headers("POST", "/files", raw))
        except urllib.error.HTTPError as exc:
            assert exc.code == 413
        else:
            raise AssertionError("oversized file payload should be rejected with 413")
    finally:
        server.shutdown()


def test_oversized_file_decoded_content_is_rejected_with_413(tmp_path, monkeypatch):
    import base64

    from hermes_link.http_limits import HttpLimits

    server, base = start_server(tmp_path, monkeypatch, http_limits=HttpLimits(max_file_decoded_bytes=8, max_file_encoded_bytes=1024))
    try:
        content_b64 = base64.b64encode(b"x" * 100).decode()
        body = {"filename": "medium.bin", "content_base64": content_b64}
        raw = json.dumps(body).encode()
        try:
            request("POST", base + "/files", body, signed_headers("POST", "/files", raw))
        except urllib.error.HTTPError as exc:
            assert exc.code == 413
        else:
            raise AssertionError("oversized decoded file content should be rejected with 413")
    finally:
        server.shutdown()


def test_monitoring_requires_signature(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    try:
        try:
            request("GET", base + "/monitoring")
        except urllib.error.HTTPError as exc:
            assert exc.code == 401
        else:
            raise AssertionError("unsigned /monitoring should be rejected")
    finally:
        server.shutdown()


def test_monitoring_requires_capability(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    store = LinkStore(tmp_path / "link.db")
    store.upsert_pairing(PairingRecord("box-empty", "http://127.0.0.1:9994", "secret-empty", "dispatch", granted_capabilities=[]))
    try:
        headers = sign_request("box-empty", "secret-empty", "GET", "/monitoring", b"")
        try:
            request("GET", base + "/monitoring", headers=headers)
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
            body = json.loads(exc.read().decode())
            assert body["capability"] == "monitoring.read"
        else:
            raise AssertionError("box-empty should be denied /monitoring")
    finally:
        server.shutdown()


def test_monitoring_disabled_by_default_returns_403(tmp_path, monkeypatch):
    # start_server's default config has no "monitoring" key at all -- must
    # default to disabled, not KeyError.
    server, base = start_server(tmp_path, monkeypatch)
    try:
        headers = signed_headers("GET", "/monitoring")
        try:
            request("GET", base + "/monitoring", headers=headers)
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
            body = json.loads(exc.read().decode())
            assert body["error"] == "monitoring disabled"
        else:
            raise AssertionError("monitoring should be disabled by default")
    finally:
        server.shutdown()


def test_monitoring_enabled_returns_and_persists_observation(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_LINK_HERMES_BIN", "/nonexistent/hermes-for-test")
    paths = LinkPaths(tmp_path, tmp_path / "link.db", tmp_path / "config.json")
    config = LinkConfig(
        "box-b", "Box B", "http://127.0.0.1:0",
        {"profiles": ["default"], "max_task_seconds": 5, "monitoring": {"enabled": True, "timeout_seconds": 5, "systemd_services": [], "http_probes": [], "retail_release": {"enabled": False}}},
    )
    save_config(paths, config)
    store = LinkStore(paths.db_path)
    store.init_schema()
    store.upsert_pairing(
        PairingRecord("box-a", "http://127.0.0.1:9999", "secret", "dispatch", granted_capabilities=["monitoring.read"])
    )
    handler = make_handler(paths, config, store)
    server = LinkHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        headers = sign_request("box-a", "secret", "GET", "/monitoring", b"")
        status, data = request("GET", base + "/monitoring", headers=headers)
        assert status == 200
        assert data["kind"] == "monitoring"

        persisted = store.get_monitoring_observation()
        assert persisted is not None
        assert persisted["observation"]["kind"] == "monitoring"
    finally:
        server.shutdown()
