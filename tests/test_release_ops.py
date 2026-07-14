from __future__ import annotations

from pathlib import Path
import subprocess

import pytest

from hermes_link import release_ops


# ---------------------------------------------------------------------------
# CalVer validation
# ---------------------------------------------------------------------------


def test_validate_calver_accepts_strict_format():
    assert release_ops.validate_calver("v2026.07.14-1") == "v2026.07.14-1"


@pytest.mark.parametrize(
    "version",
    [
        "v2026.7.14-1",  # month not zero-padded
        "2026.07.14-1",  # missing leading v
        "v2026.07.14",  # missing -N suffix
        "v2026.13.01-1",  # invalid month
        "v2026.07.32-1",  # invalid day
        "v2026.07.14-",  # missing counter digits
        "latest",
        "; rm -rf /",
    ],
)
def test_validate_calver_rejects_malformed_versions(version):
    with pytest.raises(release_ops.InvalidReleaseVersion):
        release_ops.validate_calver(version)


# ---------------------------------------------------------------------------
# Fixed argv construction -- the allowlist contract
# ---------------------------------------------------------------------------


def test_build_release_argv_check_is_check_and_json_only():
    assert release_ops.build_release_argv("/opt/update.sh", "check") == ["/opt/update.sh", "--check", "--json"]


def test_build_release_argv_stage_is_stage_only_yes_json():
    assert release_ops.build_release_argv("/opt/update.sh", "stage") == ["/opt/update.sh", "--stage-only", "--yes", "--json"]


def test_build_release_argv_rollback_is_rollback_yes_json():
    assert release_ops.build_release_argv("/opt/update.sh", "rollback") == ["/opt/update.sh", "--rollback", "--yes", "--json"]


def test_build_release_argv_activate_requires_valid_calver_and_includes_it():
    argv = release_ops.build_release_argv("/opt/update.sh", "activate", version="v2026.07.14-1")
    assert argv == ["/opt/update.sh", "--activate-staged", "v2026.07.14-1", "--yes", "--json"]


def test_build_release_argv_activate_without_version_raises():
    with pytest.raises(release_ops.InvalidReleaseVersion):
        release_ops.build_release_argv("/opt/update.sh", "activate")


def test_build_release_argv_activate_rejects_non_calver_version():
    with pytest.raises(release_ops.InvalidReleaseVersion):
        release_ops.build_release_argv("/opt/update.sh", "activate", version="latest")


def test_build_release_argv_unknown_action_raises():
    with pytest.raises(release_ops.UnknownReleaseAction):
        release_ops.build_release_argv("/opt/update.sh", "delete-everything")


def test_build_release_argv_check_ignores_stray_version():
    # check/stage/rollback never take a VERSION per the staged updater contract;
    # build_release_argv only ever consults version for "activate".
    assert release_ops.build_release_argv("/opt/update.sh", "check", version="v2026.07.14-1") == ["/opt/update.sh", "--check", "--json"]


# ---------------------------------------------------------------------------
# Bounded, sanitized output
# ---------------------------------------------------------------------------


def test_sanitize_output_bounds_length_with_marker():
    huge = "x" * 5000
    result = release_ops.sanitize_output(huge, max_chars=100)
    assert result.startswith("x" * 100)
    assert "truncated" in result


def test_sanitize_output_passes_short_text_unchanged():
    assert release_ops.sanitize_output("ok") == "ok"


def test_sanitize_output_handles_none():
    assert release_ops.sanitize_output(None) == ""


# ---------------------------------------------------------------------------
# Target prefix confinement
# ---------------------------------------------------------------------------


def test_confine_to_prefix_accepts_script_inside_prefix(tmp_path):
    prefix = tmp_path / "ellie-retail"
    prefix.mkdir()
    script = prefix / "update.sh"
    script.write_text("#!/usr/bin/env bash\nexit 0\n")
    resolved = release_ops.confine_to_prefix(script, prefix)
    assert resolved == script.resolve()


def test_confine_to_prefix_rejects_script_outside_prefix(tmp_path):
    prefix = tmp_path / "ellie-retail"
    prefix.mkdir()
    outside_script = tmp_path / "elsewhere" / "update.sh"
    outside_script.parent.mkdir()
    outside_script.write_text("#!/usr/bin/env bash\nexit 0\n")
    with pytest.raises(release_ops.ReleaseTargetOutsidePrefix):
        release_ops.confine_to_prefix(outside_script, prefix)


def test_confine_to_prefix_rejects_traversal_outside_prefix(tmp_path):
    prefix = tmp_path / "ellie-retail"
    prefix.mkdir()
    traversal = str(prefix / ".." / "escape.sh")
    with pytest.raises(release_ops.ReleaseTargetOutsidePrefix):
        release_ops.confine_to_prefix(traversal, prefix)


# ---------------------------------------------------------------------------
# run_release_operation: fixed argv, no shell, bounded timeout/output
# ---------------------------------------------------------------------------


def _write_argv_recorder(tmp_path: Path) -> Path:
    prefix = tmp_path / "ellie-retail"
    prefix.mkdir()
    script = prefix / "update.sh"
    marker = tmp_path / "argv.txt"
    script.write_text(f"#!/usr/bin/env bash\nprintf '%s\\n' \"$@\" > {str(marker)!r}\nprintf '{{\"ok\": true}}'\nexit 0\n")
    script.chmod(0o755)
    return prefix


def test_run_release_operation_invokes_fixed_argv_only_for_check(tmp_path):
    prefix = _write_argv_recorder(tmp_path)
    result = release_ops.run_release_operation(prefix / "update.sh", prefix, "check", timeout_seconds=5)
    assert result.status == "succeeded"
    assert result.exit_code == 0
    assert (tmp_path / "argv.txt").read_text().splitlines() == ["--check", "--json"]


def test_run_release_operation_invokes_fixed_argv_only_for_activate(tmp_path):
    prefix = _write_argv_recorder(tmp_path)
    result = release_ops.run_release_operation(prefix / "update.sh", prefix, "activate", version="v2026.07.14-1", timeout_seconds=5)
    assert result.status == "succeeded"
    assert (tmp_path / "argv.txt").read_text().splitlines() == ["--activate-staged", "v2026.07.14-1", "--yes", "--json"]


def test_run_release_operation_rejects_activate_with_invalid_version_before_running(tmp_path):
    prefix = _write_argv_recorder(tmp_path)
    with pytest.raises(release_ops.InvalidReleaseVersion):
        release_ops.run_release_operation(prefix / "update.sh", prefix, "activate", version="not-a-version", timeout_seconds=5)
    assert not (tmp_path / "argv.txt").exists()


def test_run_release_operation_does_not_shell_expand_arguments(tmp_path):
    prefix = tmp_path / "ellie-retail"
    prefix.mkdir()
    script = prefix / "update.sh"
    script.write_text("#!/usr/bin/env bash\nprintf '%s' \"$1\"\nexit 0\n")
    script.chmod(0o755)
    result = release_ops.run_release_operation(script, prefix, "check", timeout_seconds=5)
    assert result.status == "succeeded"
    assert result.stdout == "--check"


def test_run_release_operation_never_uses_shell_true(tmp_path, monkeypatch):
    prefix = tmp_path / "ellie-retail"
    prefix.mkdir()
    script = prefix / "update.sh"
    script.write_text("#!/usr/bin/env bash\nexit 0\n")
    script.chmod(0o755)

    captured = {}
    real_run = subprocess.run

    def spy(argv, **kwargs):
        captured["argv"] = argv
        captured["shell"] = kwargs.get("shell")
        return real_run(argv, **kwargs)

    monkeypatch.setattr(release_ops.subprocess, "run", spy)
    release_ops.run_release_operation(script, prefix, "check", timeout_seconds=5)

    assert captured["shell"] is False
    assert isinstance(captured["argv"], list)


def test_run_release_operation_rejects_script_outside_prefix(tmp_path):
    prefix = tmp_path / "ellie-retail"
    prefix.mkdir()
    outside = tmp_path / "outside.sh"
    outside.write_text("#!/usr/bin/env bash\nexit 0\n")
    outside.chmod(0o755)
    with pytest.raises(release_ops.ReleaseTargetOutsidePrefix):
        release_ops.run_release_operation(outside, prefix, "check", timeout_seconds=5)


def test_run_release_operation_times_out_without_hanging(tmp_path):
    prefix = tmp_path / "ellie-retail"
    prefix.mkdir()
    script = prefix / "update.sh"
    script.write_text("#!/usr/bin/env bash\nsleep 5\n")
    script.chmod(0o755)
    result = release_ops.run_release_operation(script, prefix, "check", timeout_seconds=0.2)
    assert result.status == "timed_out"
    assert result.exit_code is None


def test_run_release_operation_bounds_output(tmp_path):
    prefix = tmp_path / "ellie-retail"
    prefix.mkdir()
    script = prefix / "update.sh"
    script.write_text("#!/usr/bin/env python3\nimport sys\nsys.stdout.write('x' * 20000)\nsys.exit(0)\n")
    script.chmod(0o755)
    result = release_ops.run_release_operation(script, prefix, "check", timeout_seconds=5)
    assert len(result.stdout) <= 4200


def test_run_release_operation_failure_exit_code_reports_failed(tmp_path):
    prefix = tmp_path / "ellie-retail"
    prefix.mkdir()
    script = prefix / "update.sh"
    script.write_text("#!/usr/bin/env bash\necho boom 1>&2\nexit 3\n")
    script.chmod(0o755)
    result = release_ops.run_release_operation(script, prefix, "check", timeout_seconds=5)
    assert result.status == "failed"
    assert result.exit_code == 3
    assert "boom" in result.stderr
