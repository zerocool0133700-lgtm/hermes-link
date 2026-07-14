from __future__ import annotations

from pathlib import Path

from hermes_link.release_check import check_release


def _write_fake_update_script(tmp_path: Path, exit_code: int, stdout: str = "latest: v1\ninstalled: v1\n") -> Path:
    script = tmp_path / "update.sh"
    script.write_text(f"#!/usr/bin/env python3\nimport sys\nsys.stdout.write({stdout!r})\nsys.exit({exit_code})\n")
    script.chmod(0o755)
    return script


def test_exit_code_0_reports_current(tmp_path):
    script = _write_fake_update_script(tmp_path, 0, "latest: v2026.07.13-1\ninstalled: v2026.07.13-1\n")
    result = check_release(script, timeout_seconds=5)
    assert result == {"status": "current", "exit_code": 0, "output": "latest: v2026.07.13-1\ninstalled: v2026.07.13-1"}


def test_exit_code_10_reports_update_available(tmp_path):
    script = _write_fake_update_script(tmp_path, 10, "latest: v2026.07.14-1\ninstalled: v2026.07.13-1\n")
    result = check_release(script, timeout_seconds=5)
    assert result["status"] == "update_available"
    assert result["exit_code"] == 10


def test_other_exit_code_reports_error(tmp_path):
    script = _write_fake_update_script(tmp_path, 1, "some gh failure\n")
    result = check_release(script, timeout_seconds=5)
    assert result["status"] == "error"
    assert result["exit_code"] == 1


def test_missing_script_reports_unavailable(tmp_path):
    result = check_release(tmp_path / "does-not-exist.sh", timeout_seconds=5)
    assert result == {"status": "unavailable", "exit_code": None}


def test_timeout_reports_error_without_hanging(tmp_path):
    script = tmp_path / "slow.sh"
    script.write_text("#!/usr/bin/env bash\nsleep 5\n")
    script.chmod(0o755)
    result = check_release(script, timeout_seconds=0.2)
    assert result == {"status": "error", "exit_code": None, "error": "timed out"}


def test_output_is_bounded(tmp_path):
    huge = "x" * 5000
    script = _write_fake_update_script(tmp_path, 0, huge)
    result = check_release(script, timeout_seconds=5)
    assert len(result["output"]) <= 2000


def test_never_passes_activation_flags(tmp_path):
    # A wrapper script that records its argv proves check_release() invokes
    # exactly `<script> --check` and nothing else -- no --yes/--rollback/etc.
    marker = tmp_path / "argv.txt"
    recorder = tmp_path / "record.sh"
    recorder.write_text(f"#!/usr/bin/env bash\nprintf '%s\\n' \"$@\" > {str(marker)!r}\nexit 0\n")
    recorder.chmod(0o755)
    check_release(recorder, timeout_seconds=5)
    assert marker.read_text().strip() == "--check"
