from __future__ import annotations

from pathlib import Path
import subprocess
from typing import Any

_MAX_OUTPUT_CHARS = 2000

_STATUS_BY_EXIT_CODE = {0: "current", 10: "update_available"}


def check_release(update_script: str | Path, timeout_seconds: int = 30) -> dict[str, Any]:
    """Read-only adapter around `<update_script> --check`.

    Never invokes any flag other than --check; there is no code path here that
    can stage, activate, or roll back a release.
    """
    script = Path(update_script)
    try:
        proc = subprocess.run(
            [str(script), "--check"],
            text=True,
            capture_output=True,
            timeout=timeout_seconds,
            shell=False,
        )
    except FileNotFoundError:
        return {"status": "unavailable", "exit_code": None}
    except subprocess.TimeoutExpired:
        return {"status": "error", "exit_code": None, "error": "timed out"}
    output = (proc.stdout or "").strip()
    if len(output) > _MAX_OUTPUT_CHARS:
        output = output[:_MAX_OUTPUT_CHARS]
    status = _STATUS_BY_EXIT_CODE.get(proc.returncode, "error")
    return {"status": status, "exit_code": proc.returncode, "output": output}
