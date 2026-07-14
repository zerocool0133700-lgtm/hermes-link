import os
import stat
import time
from pathlib import Path

from hermes_link.executor import run_hermes_task


def make_fake_hermes(path: Path):
    path.write_text("#!/usr/bin/env python3\nimport sys\nprint('ARGS=' + repr(sys.argv[1:]))\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def test_executor_runs_hermes_without_shell_joining_prompt(tmp_path, monkeypatch):
    fake = tmp_path / "hermes"
    make_fake_hermes(fake)
    monkeypatch.setenv("HERMES_LINK_HERMES_BIN", str(fake))

    result = run_hermes_task("hello; rm -rf /", options={"profile": "remote", "toolsets": "terminal,file", "timeout_seconds": 5})

    assert result.status == "succeeded"
    assert result.exit_code == 0
    assert "chat" in result.stdout
    assert "hello; rm -rf /" in result.stdout
    assert "--profile" in result.stdout
    assert "--toolsets" in result.stdout


def test_executor_reports_timeout(tmp_path, monkeypatch):
    fake = tmp_path / "hermes"
    fake.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(2)\n")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("HERMES_LINK_HERMES_BIN", str(fake))

    result = run_hermes_task("slow", options={"timeout_seconds": 1})

    assert result.status == "timed_out"
    assert result.exit_code is None
    assert "timed out" in result.stderr.lower()


def test_executor_drains_large_output_continuously_instead_of_deadlocking(tmp_path, monkeypatch):
    # A pipe write larger than the OS pipe buffer (typically 64KB on Linux) blocks
    # the child until someone reads it. The old implementation never reads
    # stdout/stderr until after the process exits, so a chatty child would block
    # forever on write() while we block forever on poll() -- a deadlock that
    # only "resolves" by hitting the timeout. Draining continuously lets a big
    # writer finish and exit well inside a short timeout.
    fake = tmp_path / "hermes"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "sys.stdout.write('A' * 500000)\n"
    )
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("HERMES_LINK_HERMES_BIN", str(fake))

    result = run_hermes_task("big output", options={"timeout_seconds": 5})

    assert result.status == "succeeded"
    assert len(result.stdout) == 500000


def test_executor_truncates_captured_output_with_deterministic_marker(tmp_path, monkeypatch):
    fake = tmp_path / "hermes"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "sys.stdout.write('B' * 10000)\n"
    )
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("HERMES_LINK_HERMES_BIN", str(fake))

    result = run_hermes_task("truncate me", options={"timeout_seconds": 5, "max_output_bytes": 100})

    assert result.status == "succeeded"
    assert result.stdout.startswith("B" * 100)
    assert "truncated" in result.stdout.lower()
    assert len(result.stdout) < 10000
    assert result.stdout_truncated is True
    assert result.stderr_truncated is False


def test_executor_kills_full_process_group_on_timeout(tmp_path, monkeypatch):
    pid_file = tmp_path / "child.pid"
    done_file = tmp_path / "child.done"
    child_script = tmp_path / "child.py"
    child_script.write_text(
        "import os, pathlib, time\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()))\n"
        "time.sleep(3)\n"
        f"pathlib.Path({str(done_file)!r}).write_text('done')\n"
    )
    fake = tmp_path / "hermes"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, {str(child_script)!r}])\n"
        "time.sleep(30)\n"
    )
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("HERMES_LINK_HERMES_BIN", str(fake))

    result = run_hermes_task("spawn a child", options={"timeout_seconds": 1})

    assert result.status == "timed_out"

    deadline = time.monotonic() + 2
    while not pid_file.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert pid_file.exists()
    child_pid = int(pid_file.read_text())

    with_grace = time.monotonic() + 1
    alive = True
    while time.monotonic() < with_grace:
        try:
            os.kill(child_pid, 0)
        except ProcessLookupError:
            alive = False
            break
        time.sleep(0.05)
    assert not alive, "grandchild process was not terminated when the process group was killed"
    assert not done_file.exists()
