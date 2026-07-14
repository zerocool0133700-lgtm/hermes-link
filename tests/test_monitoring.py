from __future__ import annotations

import json
import stat
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from hermes_link import monitoring
from hermes_link.config import LinkConfig


def test_uptime_seconds_returns_non_negative_int():
    value = monitoring._uptime_seconds()
    assert value is None or (isinstance(value, int) and value >= 0)


def test_load_average_returns_three_floats_or_none():
    value = monitoring._load_average()
    assert value is None or (isinstance(value, list) and len(value) == 3 and all(isinstance(v, float) for v in value))


def test_memory_bytes_reports_total_and_available():
    value = monitoring._memory_bytes()
    assert value is None or (value["total_bytes"] > 0 and value["available_bytes"] >= 0)


def test_disk_bytes_reports_total_and_free_for_root():
    value = monitoring._disk_bytes("/")
    assert value is not None
    assert value["total_bytes"] > 0
    assert value["free_bytes"] >= 0


def test_hermes_version_returns_stdout_only_no_argv_leak(tmp_path, monkeypatch):
    fake = tmp_path / "hermes"
    fake.write_text("#!/usr/bin/env python3\nprint('hermes 9.9.9')\n")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("HERMES_LINK_HERMES_BIN", str(fake))
    version = monitoring._hermes_version(timeout_seconds=5)
    assert version == "hermes 9.9.9"


def test_hermes_version_returns_none_when_binary_missing(monkeypatch):
    monkeypatch.setenv("HERMES_LINK_HERMES_BIN", "/nonexistent/hermes-binary-for-test")
    assert monitoring._hermes_version(timeout_seconds=5) is None


def test_hermes_version_returns_none_on_timeout(tmp_path, monkeypatch):
    fake = tmp_path / "hermes"
    fake.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(5)\n")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("HERMES_LINK_HERMES_BIN", str(fake))
    assert monitoring._hermes_version(timeout_seconds=0.1) is None


def _write_fake_systemctl(tmp_path, state_by_service: dict[str, str]):
    fake = tmp_path / "systemctl"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"states = {state_by_service!r}\n"
        "name = sys.argv[-1]\n"
        "state = states.get(name, 'inactive')\n"
        "print(state)\n"
        "sys.exit(0 if state == 'active' else 3)\n"
    )
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    return fake


def test_systemd_service_state_reports_active(tmp_path, monkeypatch):
    fake = _write_fake_systemctl(tmp_path, {"ellie-retail-app.service": "active"})
    monkeypatch.setenv("HERMES_LINK_SYSTEMCTL_BIN", str(fake))
    assert monitoring._systemd_service_state("ellie-retail-app.service", timeout_seconds=5) == "active"


def test_systemd_service_state_reports_failed(tmp_path, monkeypatch):
    fake = _write_fake_systemctl(tmp_path, {"ellie-retail-life.service": "failed"})
    monkeypatch.setenv("HERMES_LINK_SYSTEMCTL_BIN", str(fake))
    assert monitoring._systemd_service_state("ellie-retail-life.service", timeout_seconds=5) == "failed"


def test_systemd_service_state_unknown_when_binary_missing(monkeypatch):
    monkeypatch.setenv("HERMES_LINK_SYSTEMCTL_BIN", "/nonexistent/systemctl-for-test")
    assert monitoring._systemd_service_state("anything.service", timeout_seconds=5) == "unknown"


def test_systemd_service_state_unknown_on_timeout(tmp_path, monkeypatch):
    fake = tmp_path / "systemctl"
    fake.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(5)\n")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("HERMES_LINK_SYSTEMCTL_BIN", str(fake))
    assert monitoring._systemd_service_state("anything.service", timeout_seconds=0.1) == "unknown"


def _start_probe_target(status_code: int = 200):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            self.send_response(status_code)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/health"


def test_http_probe_ok_reports_status_and_latency():
    server, url = _start_probe_target(200)
    try:
        result = monitoring._http_probe("app", url, timeout_seconds=5)
        assert result == {"name": "app", "ok": True, "status_code": 200, "latency_ms": result["latency_ms"], "error": None}
        assert result["latency_ms"] >= 0
    finally:
        server.shutdown()


def test_http_probe_reports_non_2xx_as_not_ok():
    server, url = _start_probe_target(503)
    try:
        result = monitoring._http_probe("app", url, timeout_seconds=5)
        assert result["ok"] is False
        assert result["status_code"] == 503
    finally:
        server.shutdown()


def test_http_probe_connection_refused_is_bounded_and_no_message_leak():
    result = monitoring._http_probe("app", "http://127.0.0.1:1/never-listens", timeout_seconds=1)
    assert result["ok"] is False
    assert result["status_code"] is None
    assert result["error"]
    assert len(result["error"]) <= 100


def test_http_probe_rejects_non_localhost_url_without_making_a_request():
    result = monitoring._http_probe("app", "http://example.invalid/health", timeout_seconds=1)
    assert result["ok"] is False
    assert result["error"] == "non-localhost url rejected"


def test_is_localhost_url_accepts_loopback_forms():
    assert monitoring._is_localhost_url("http://127.0.0.1:8080/x") is True
    assert monitoring._is_localhost_url("http://localhost:8080/x") is True
    assert monitoring._is_localhost_url("http://[::1]:8080/x") is True
    assert monitoring._is_localhost_url("http://example.invalid/x") is False


def _write_manifest(path, version: str, components: dict, created_at: str = "2026-07-14T00:00:00Z") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"schema_version": 1, "version": version, "created_at": created_at, "components": components, "files": {}}))


def test_read_manifest_returns_version_components_created_at(tmp_path):
    manifest_path = tmp_path / "current" / "manifest.json"
    _write_manifest(manifest_path, "v2026.07.13-1", {"ellie-app": "abc123"})
    data = monitoring._read_manifest(manifest_path)
    assert data == {"version": "v2026.07.13-1", "components": {"ellie-app": "abc123"}, "created_at": "2026-07-14T00:00:00Z"}


def test_read_manifest_returns_none_when_missing(tmp_path):
    assert monitoring._read_manifest(tmp_path / "current" / "manifest.json") is None


def test_read_manifest_returns_none_on_invalid_json(tmp_path):
    path = tmp_path / "current" / "manifest.json"
    path.parent.mkdir(parents=True)
    path.write_text("not json")
    assert monitoring._read_manifest(path) is None


def _write_fake_verify_script(tmp_path, exit_code: int, stderr: str = ""):
    script = tmp_path / "retail_release.py"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"sys.stderr.write({stderr!r})\n"
        f"sys.exit({exit_code})\n"
    )
    script.chmod(0o755)
    return script


def test_verify_manifest_true_and_zero_errors_on_success(tmp_path):
    script = _write_fake_verify_script(tmp_path, 0)
    verified, error_count = monitoring._verify_manifest(script, tmp_path / "current", timeout_seconds=5)
    assert verified is True
    assert error_count == 0


def test_verify_manifest_false_and_error_count_on_failure(tmp_path):
    script = _write_fake_verify_script(tmp_path, 1, stderr="hash mismatch: a\nmissing: b\n")
    verified, error_count = monitoring._verify_manifest(script, tmp_path / "current", timeout_seconds=5)
    assert verified is False
    assert error_count == 2


def test_verify_manifest_none_when_script_missing(tmp_path):
    verified, error_count = monitoring._verify_manifest(tmp_path / "does-not-exist.py", tmp_path / "current", timeout_seconds=5)
    assert verified is None
    assert error_count == 0


def test_retail_release_observation_disabled_by_default():
    assert monitoring._retail_release_observation({}, timeout_seconds=5) == {"enabled": False}


def test_retail_release_observation_reports_current_and_previous(tmp_path):
    prefix = tmp_path / "ellie-retail"
    _write_manifest(prefix / "current" / "manifest.json", "v2", {"ellie-app": "sha2"})
    _write_manifest(prefix / "previous" / "manifest.json", "v1", {"ellie-app": "sha1"})
    result = monitoring._retail_release_observation({"enabled": True, "prefix": str(prefix)}, timeout_seconds=5)
    assert result["enabled"] is True
    assert result["current"] == {"version": "v2", "components": {"ellie-app": "sha2"}, "created_at": "2026-07-14T00:00:00Z"}
    assert result["previous"] == {"version": "v1", "components": {"ellie-app": "sha1"}, "created_at": "2026-07-14T00:00:00Z"}
    assert result["manifest_verified"] is None  # no retail_release.py present
    assert result["manifest_error_count"] == 0
    assert result["update_check"] is None  # no update_script configured


def test_retail_release_observation_runs_verify_and_update_check_when_configured(tmp_path):
    prefix = tmp_path / "ellie-retail"
    _write_manifest(prefix / "current" / "manifest.json", "v2", {"ellie-app": "sha2"})
    _write_fake_verify_script(prefix, 0)
    update_script = tmp_path / "update.sh"
    update_script.write_text("#!/usr/bin/env python3\nimport sys\nsys.stdout.write('latest: v2\\ninstalled: v2\\n')\nsys.exit(0)\n")
    update_script.chmod(0o755)
    result = monitoring._retail_release_observation(
        {"enabled": True, "prefix": str(prefix), "update_script": str(update_script)}, timeout_seconds=5
    )
    assert result["manifest_verified"] is True
    assert result["update_check"] == {"status": "current", "exit_code": 0, "output": "latest: v2\ninstalled: v2"}


def test_retail_release_observation_never_includes_prefix_or_paths(tmp_path):
    prefix = tmp_path / "ellie-retail"
    _write_manifest(prefix / "current" / "manifest.json", "v2", {"ellie-app": "sha2"})
    result = monitoring._retail_release_observation({"enabled": True, "prefix": str(prefix)}, timeout_seconds=5)
    dumped = json.dumps(result)
    assert str(prefix) not in dumped
    assert str(tmp_path) not in dumped


def _config_with_monitoring(**overrides) -> LinkConfig:
    caps = {
        "monitoring": {
            "enabled": True,
            "timeout_seconds": 5,
            "systemd_services": [],
            "http_probes": [],
            "retail_release": {"enabled": False, "prefix": None, "update_script": None},
        }
    }
    caps["monitoring"].update(overrides)
    return LinkConfig(node_id="box-a", display_name="Box A", capabilities=caps)


def test_collect_observation_has_expected_top_level_shape():
    config = _config_with_monitoring()
    observation = monitoring.collect_observation(config)
    assert observation["kind"] == "monitoring"
    assert observation["collected_at"]
    assert observation["protocol_version"] == monitoring.PROTOCOL_VERSION
    assert "hermes_link_version" in observation["versions"]
    assert set(observation["host"]) == {"uptime_seconds", "load_average", "memory", "disk"}
    assert observation["systemd_services"] == {}
    assert observation["http_probes"] == []
    assert observation["retail_release"] == {"enabled": False}


def test_collect_observation_skips_systemd_and_probes_when_not_configured():
    config = _config_with_monitoring(systemd_services=[], http_probes=[])
    observation = monitoring.collect_observation(config)
    assert observation["systemd_services"] == {}
    assert observation["http_probes"] == []


def test_collect_observation_runs_configured_systemd_and_probes(tmp_path, monkeypatch):
    fake_systemctl = _write_fake_systemctl(tmp_path, {"ellie-retail-app.service": "active"})
    monkeypatch.setenv("HERMES_LINK_SYSTEMCTL_BIN", str(fake_systemctl))
    server, url = _start_probe_target(200)
    try:
        config = _config_with_monitoring(
            systemd_services=["ellie-retail-app.service"],
            http_probes=[{"name": "app", "url": url}],
        )
        observation = monitoring.collect_observation(config)
        assert observation["systemd_services"] == {"ellie-retail-app.service": "active"}
        assert observation["http_probes"][0]["name"] == "app"
        assert observation["http_probes"][0]["ok"] is True
    finally:
        server.shutdown()


def test_collect_observation_respects_explicit_timeout_override(tmp_path, monkeypatch):
    fake = tmp_path / "systemctl"
    fake.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(5)\n")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("HERMES_LINK_SYSTEMCTL_BIN", str(fake))
    config = _config_with_monitoring(systemd_services=["slow.service"], timeout_seconds=30)
    observation = monitoring.collect_observation(config, timeout_seconds=0.1)
    assert observation["systemd_services"]["slow.service"] == "unknown"


def test_derive_status_offline_when_not_online():
    assert monitoring.derive_status(online=False, observation=None) == "offline"
    assert monitoring.derive_status(online=False, observation={"protocol_version": 1}) == "offline"


def test_derive_status_online_with_no_observation():
    assert monitoring.derive_status(online=True, observation=None) == "online"


def test_derive_status_online_when_everything_healthy():
    observation = {
        "protocol_version": monitoring.PROTOCOL_VERSION,
        "http_probes": [{"ok": True}],
        "systemd_services": {"app.service": "active"},
        "retail_release": {"manifest_verified": True, "update_check": {"status": "current"}},
    }
    assert monitoring.derive_status(online=True, observation=observation) == "online"


def test_derive_status_incompatible_when_protocol_version_is_newer():
    observation = {"protocol_version": monitoring.PROTOCOL_VERSION + 1}
    assert monitoring.derive_status(online=True, observation=observation) == "incompatible"


def test_derive_status_degraded_on_failed_probe():
    observation = {"protocol_version": monitoring.PROTOCOL_VERSION, "http_probes": [{"ok": False}], "systemd_services": {}, "retail_release": {}}
    assert monitoring.derive_status(online=True, observation=observation) == "degraded"


def test_derive_status_degraded_on_inactive_systemd_service():
    observation = {"protocol_version": monitoring.PROTOCOL_VERSION, "http_probes": [], "systemd_services": {"app.service": "failed"}, "retail_release": {}}
    assert monitoring.derive_status(online=True, observation=observation) == "degraded"


def test_derive_status_degraded_on_manifest_verification_failure():
    observation = {"protocol_version": monitoring.PROTOCOL_VERSION, "http_probes": [], "systemd_services": {}, "retail_release": {"manifest_verified": False}}
    assert monitoring.derive_status(online=True, observation=observation) == "degraded"


def test_derive_status_degraded_on_update_check_error():
    observation = {"protocol_version": monitoring.PROTOCOL_VERSION, "http_probes": [], "systemd_services": {}, "retail_release": {"update_check": {"status": "error"}}}
    assert monitoring.derive_status(online=True, observation=observation) == "degraded"
