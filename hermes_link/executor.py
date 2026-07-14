from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import signal
import subprocess
import threading
import time
from typing import Any, Callable


DEFAULT_MAX_OUTPUT_BYTES = 2_000_000


@dataclass(slots=True)
class TaskExecutionResult:
    status: str
    exit_code: int | None
    stdout: str
    stderr: str
    stdout_truncated: bool = False
    stderr_truncated: bool = False


def build_hermes_command(prompt: str, options: dict[str, Any] | None = None) -> list[str]:
    options = options or {}
    hermes_bin = os.getenv("HERMES_LINK_HERMES_BIN", "hermes")
    cmd = [hermes_bin]
    if profile := options.get("profile"):
        cmd.extend(["--profile", str(profile)])
    if resume_session := options.get("resume_session"):
        cmd.extend(["--resume", str(resume_session)])
    cmd.extend(["chat", "-q", prompt])
    if toolsets := options.get("toolsets"):
        cmd.extend(["--toolsets", str(toolsets)])
    return cmd


class _StreamCapture:
    """Bounds a stream's captured text, truncating deterministically once full.

    Once `max_bytes` characters have been captured, further input is dropped
    and `truncated` is set so the caller can append a marker -- rather than
    silently growing without bound or cutting off mid-write with no signal.
    """

    def __init__(self) -> None:
        self._chunks: list[str] = []
        self._length = 0
        self.truncated = False
        self._lock = threading.Lock()

    def feed(self, chunk: str, max_bytes: int) -> None:
        with self._lock:
            if self.truncated:
                return
            remaining = max_bytes - self._length
            if remaining <= 0:
                self.truncated = True
                return
            if len(chunk) > remaining:
                self._chunks.append(chunk[:remaining])
                self._length = max_bytes
                self.truncated = True
            else:
                self._chunks.append(chunk)
                self._length += len(chunk)

    def text(self) -> str:
        with self._lock:
            result = "".join(self._chunks)
            if self.truncated:
                result += f"\n[hermes-link: output truncated after {self._length} bytes]\n"
            return result


def _drain(stream, capture: _StreamCapture, max_bytes: int) -> None:
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            capture.feed(chunk, max_bytes)
    finally:
        stream.close()


def _kill_process_group(proc: subprocess.Popen) -> None:
    """Kill the whole process group started for `proc` (started via start_new_session).

    A plain proc.kill() only signals the direct child; anything it spawned
    (e.g. a grandchild left running past a timeout) would be orphaned. Killing
    the process group tears down the whole tree.
    """
    try:
        pgid = os.getpgid(proc.pid)
    except ProcessLookupError:
        return
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_hermes_task(
    prompt: str,
    options: dict[str, Any] | None = None,
    max_timeout_seconds: int = 600,
    should_cancel: Callable[[], bool] | None = None,
    cancel_poll_seconds: float = 1.0,
    max_output_bytes: int | None = None,
) -> TaskExecutionResult:
    options = options or {}
    timeout = int(options.get("timeout_seconds", max_timeout_seconds))
    timeout = max(1, min(timeout, max_timeout_seconds))
    output_limit = int(options.get("max_output_bytes") or max_output_bytes or DEFAULT_MAX_OUTPUT_BYTES)
    workdir = options.get("workdir")
    cwd = str(Path(workdir).expanduser()) if workdir else None
    cmd = build_hermes_command(prompt, options)
    if should_cancel and should_cancel():
        return TaskExecutionResult("cancelled", None, "", "Task cancelled before start")
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        return TaskExecutionResult("failed", None, "", str(exc))

    stdout_capture = _StreamCapture()
    stderr_capture = _StreamCapture()
    stdout_thread = threading.Thread(target=_drain, args=(proc.stdout, stdout_capture, output_limit), daemon=True)
    stderr_thread = threading.Thread(target=_drain, args=(proc.stderr, stderr_capture, output_limit), daemon=True)
    stdout_thread.start()
    stderr_thread.start()

    def _finish(status: str, exit_code: int | None, extra_stderr: str | None = None) -> TaskExecutionResult:
        stdout_thread.join(timeout=5)
        stderr_thread.join(timeout=5)
        stdout_text = stdout_capture.text()
        stderr_text = stderr_capture.text()
        if extra_stderr:
            stderr_text = f"{stderr_text}\n{extra_stderr}" if stderr_text else extra_stderr
        return TaskExecutionResult(status, exit_code, stdout_text, stderr_text, stdout_capture.truncated, stderr_capture.truncated)

    deadline = time.monotonic() + timeout
    poll_interval = max(0.1, float(cancel_poll_seconds))
    while proc.poll() is None:
        if should_cancel and should_cancel():
            _kill_process_group(proc)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            return _finish("cancelled", None, "Task cancelled by requester")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _kill_process_group(proc)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            return _finish("timed_out", None, f"Task timed out after {timeout} seconds")
        time.sleep(min(poll_interval, remaining))

    status = "succeeded" if proc.returncode == 0 else "failed"
    return _finish(status, proc.returncode)
