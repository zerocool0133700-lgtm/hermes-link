"""Fixed-argv adapter around the Ellie Retail staged updater contract.

This is the only place in Hermes Link allowed to invoke a retail node's
``update.sh`` beyond the read-only ``--check`` (see release_check.py). Every
call here builds its argv from a small, hardcoded allowlist keyed by action --
never from caller-supplied flags or paths -- and always runs with
``shell=False``. The staged updater contract (see docs/production-threat-model.md)
is:

  update.sh --check --json
  update.sh --stage-only --yes --json
  update.sh --activate-staged VERSION --yes --json
  update.sh --rollback --yes --json
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import subprocess

STRICT_CALVER_RE = re.compile(r"^v\d{4}\.(0[1-9]|1[0-2])\.(0[1-9]|[12]\d|3[01])-\d+$")

RELEASE_ACTIONS: tuple[str, ...] = ("check", "stage", "activate", "rollback")

# Capability required to *request* each action -- see docs/node-roles-and-capabilities.md.
# rollback shares release.activate's capability since it, like activate, mutates
# the running release and requires the same explicit second approval.
RELEASE_ACTION_CAPABILITY: dict[str, str] = {
    "check": "release.check",
    "stage": "release.stage",
    "activate": "release.activate",
    "rollback": "release.activate",
}

APPROVAL_REQUIRED_ACTIONS: frozenset[str] = frozenset({"activate", "rollback"})

_MAX_OUTPUT_CHARS = 4000


class InvalidReleaseVersion(ValueError):
    """A version string failed strict CalVer validation."""


class UnknownReleaseAction(ValueError):
    """action is not one of RELEASE_ACTIONS."""


class ReleaseTargetOutsidePrefix(ValueError):
    """The configured update_script does not live under the configured retail_release prefix."""


def validate_calver(version: str) -> str:
    if not isinstance(version, str) or not STRICT_CALVER_RE.match(version):
        raise InvalidReleaseVersion(f"version must match strict CalVer vYYYY.MM.DD-N, got {version!r}")
    return version


def build_release_argv(update_script: str | Path, action: str, version: str | None = None) -> list[str]:
    if action not in RELEASE_ACTIONS:
        raise UnknownReleaseAction(f"unknown release action: {action!r}")
    script = str(update_script)
    if action == "check":
        return [script, "--check", "--json"]
    if action == "stage":
        return [script, "--stage-only", "--yes", "--json"]
    if action == "rollback":
        return [script, "--rollback", "--yes", "--json"]
    # action == "activate"
    if not version:
        raise InvalidReleaseVersion("activate requires a version")
    validate_calver(version)
    return [script, "--activate-staged", version, "--yes", "--json"]


def sanitize_output(text: str | None, max_chars: int = _MAX_OUTPUT_CHARS, redactions: tuple[str, ...] = ()) -> str:
    text = text or ""
    for value in redactions:
        if value:
            text = text.replace(value, "[REDACTED_PATH]")
    if len(text) > max_chars:
        return text[:max_chars] + f"\n[hermes-link: output truncated after {max_chars} chars]\n"
    return text


def confine_to_prefix(update_script: str | Path, prefix: str | Path) -> Path:
    resolved_script = Path(update_script).expanduser().resolve()
    resolved_prefix = Path(prefix).expanduser().resolve()
    try:
        resolved_script.relative_to(resolved_prefix)
    except ValueError:
        raise ReleaseTargetOutsidePrefix("update script is outside the configured retail_release prefix") from None
    return resolved_script


@dataclass(slots=True)
class ReleaseOperationExecution:
    status: str  # succeeded | failed | timed_out
    exit_code: int | None
    stdout: str
    stderr: str


def run_release_operation(
    update_script: str | Path,
    prefix: str | Path,
    action: str,
    version: str | None = None,
    timeout_seconds: int = 120,
) -> ReleaseOperationExecution:
    """Confine, build, and run the fixed argv for `action`; never shell=True."""
    script_path = confine_to_prefix(update_script, prefix)
    argv = build_release_argv(script_path, action, version)
    redactions = (str(script_path), str(Path(prefix).expanduser().resolve()))
    try:
        proc = subprocess.run(argv, text=True, capture_output=True, timeout=timeout_seconds, shell=False)
    except FileNotFoundError:
        return ReleaseOperationExecution("failed", None, "", "update script unavailable")
    except subprocess.TimeoutExpired:
        return ReleaseOperationExecution("timed_out", None, "", sanitize_output(f"release operation timed out after {timeout_seconds} seconds"))
    status = "succeeded" if proc.returncode == 0 else "failed"
    return ReleaseOperationExecution(
        status,
        proc.returncode,
        sanitize_output(proc.stdout, redactions=redactions),
        sanitize_output(proc.stderr, redactions=redactions),
    )
