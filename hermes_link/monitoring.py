from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import __version__
from .models import utc_now
from .protocol import PROTOCOL_VERSION
from .release_check import check_release


def _hermes_bin() -> str:
    return os.getenv("HERMES_LINK_HERMES_BIN", "hermes")


def _uptime_seconds() -> int | None:
    try:
        with open("/proc/uptime") as handle:
            return int(float(handle.readline().split()[0]))
    except (OSError, ValueError, IndexError):
        return None


def _load_average() -> list[float] | None:
    try:
        return list(os.getloadavg())
    except OSError:
        return None


def _memory_bytes() -> dict[str, int] | None:
    values: dict[str, int] = {}
    try:
        with open("/proc/meminfo") as handle:
            for line in handle:
                key, _, rest = line.partition(":")
                if key in ("MemTotal", "MemAvailable"):
                    values[key] = int(rest.strip().split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    if "MemTotal" not in values:
        return None
    return {"total_bytes": values["MemTotal"], "available_bytes": values.get("MemAvailable", values["MemTotal"])}


def _disk_bytes(path: str = "/") -> dict[str, int] | None:
    try:
        usage = shutil.disk_usage(path)
    except OSError:
        return None
    return {"total_bytes": usage.total, "free_bytes": usage.free}


def _hermes_version(timeout_seconds: int) -> str | None:
    try:
        proc = subprocess.run(
            [_hermes_bin(), "--version"],
            text=True,
            capture_output=True,
            timeout=timeout_seconds,
            shell=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def _systemctl_bin() -> str:
    return os.getenv("HERMES_LINK_SYSTEMCTL_BIN", "systemctl")


def _systemd_service_state(name: str, timeout_seconds: int) -> str:
    try:
        proc = subprocess.run(
            [_systemctl_bin(), "--user", "is-active", name],
            text=True,
            capture_output=True,
            timeout=timeout_seconds,
            shell=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return "unknown"
    state = proc.stdout.strip()
    return state or "unknown"


_LOOPBACK_HOSTNAMES = {"localhost", "127.0.0.1", "::1"}


def _is_localhost_url(url: str) -> bool:
    try:
        hostname = urlparse(url).hostname
    except ValueError:
        return False
    if not hostname:
        return False
    if hostname in _LOOPBACK_HOSTNAMES:
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _http_probe(name: str, url: str, timeout_seconds: int) -> dict[str, Any]:
    if not _is_localhost_url(url):
        return {"name": name, "ok": False, "status_code": None, "latency_ms": None, "error": "non-localhost url rejected"}
    start = time.monotonic()
    try:
        with urllib.request.urlopen(url, timeout=timeout_seconds) as resp:
            status_code = resp.status
        latency_ms = round((time.monotonic() - start) * 1000, 1)
        return {"name": name, "ok": 200 <= status_code < 400, "status_code": status_code, "latency_ms": latency_ms, "error": None}
    except urllib.error.HTTPError as exc:
        latency_ms = round((time.monotonic() - start) * 1000, 1)
        return {"name": name, "ok": False, "status_code": exc.code, "latency_ms": latency_ms, "error": None}
    except Exception as exc:
        latency_ms = round((time.monotonic() - start) * 1000, 1)
        return {"name": name, "ok": False, "status_code": None, "latency_ms": latency_ms, "error": type(exc).__name__[:100]}


def _read_manifest(manifest_path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(manifest_path.read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    components = data.get("components")
    return {
        "version": data.get("version"),
        "components": components if isinstance(components, dict) else {},
        "created_at": data.get("created_at"),
    }


def _verify_manifest(verify_script: Path, root: Path, timeout_seconds: int) -> tuple[bool | None, int]:
    if not verify_script.exists():
        return None, 0
    try:
        proc = subprocess.run(
            ["python3", str(verify_script), "verify", str(root)],
            text=True,
            capture_output=True,
            timeout=timeout_seconds,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, 0
    if proc.returncode == 0:
        return True, 0
    errors = [line for line in (proc.stderr or "").splitlines() if line.strip()]
    return False, len(errors)


def _retail_release_observation(retail_config: dict[str, Any], timeout_seconds: int) -> dict[str, Any]:
    if not retail_config.get("enabled"):
        return {"enabled": False}
    prefix_raw = retail_config.get("prefix")
    if not isinstance(prefix_raw, str) or not prefix_raw:
        return {"enabled": True, "current": None, "previous": None, "manifest_verified": None, "manifest_error_count": 0, "update_check": None}
    prefix = Path(prefix_raw).expanduser()
    current = _read_manifest(prefix / "current" / "manifest.json")
    previous = _read_manifest(prefix / "previous" / "manifest.json")

    manifest_verified: bool | None = None
    manifest_error_count = 0
    verify_script = prefix / "retail_release.py"
    if current is not None and verify_script.exists():
        manifest_verified, manifest_error_count = _verify_manifest(verify_script, prefix / "current", timeout_seconds)

    update_check = None
    update_script_raw = retail_config.get("update_script")
    if isinstance(update_script_raw, str) and update_script_raw:
        update_check = check_release(Path(update_script_raw).expanduser(), timeout_seconds=timeout_seconds)

    return {
        "enabled": True,
        "current": current,
        "previous": previous,
        "manifest_verified": manifest_verified,
        "manifest_error_count": manifest_error_count,
        "update_check": update_check,
    }


DEFAULT_MONITORING_TIMEOUT_SECONDS = 5


def collect_observation(config, timeout_seconds: int | None = None) -> dict[str, Any]:
    monitoring_config = (config.capabilities or {}).get("monitoring") or {}
    bound = int(timeout_seconds if timeout_seconds is not None else monitoring_config.get("timeout_seconds", DEFAULT_MONITORING_TIMEOUT_SECONDS))

    systemd_services: dict[str, str] = {}
    for name in monitoring_config.get("systemd_services") or []:
        if isinstance(name, str) and name:
            systemd_services[name] = _systemd_service_state(name, bound)

    http_probes: list[dict[str, Any]] = []
    for probe in monitoring_config.get("http_probes") or []:
        if not isinstance(probe, dict):
            continue
        url = probe.get("url")
        if not isinstance(url, str) or not url:
            continue
        name = str(probe.get("name") or url)
        http_probes.append(_http_probe(name, url, bound))

    retail_config = monitoring_config.get("retail_release") or {}
    retail_release = _retail_release_observation(retail_config, bound)

    return {
        "kind": "monitoring",
        "collected_at": utc_now(),
        "protocol_version": PROTOCOL_VERSION,
        "versions": {"hermes_link_version": __version__, "hermes_version": _hermes_version(bound)},
        "host": {
            "uptime_seconds": _uptime_seconds(),
            "load_average": _load_average(),
            "memory": _memory_bytes(),
            "disk": _disk_bytes(),
        },
        "systemd_services": systemd_services,
        "http_probes": http_probes,
        "retail_release": retail_release,
    }


def _has_degraded_signal(observation: dict[str, Any] | None) -> bool:
    if not observation:
        return False
    for probe in observation.get("http_probes") or []:
        if not probe.get("ok"):
            return True
    for state in (observation.get("systemd_services") or {}).values():
        if state != "active":
            return True
    retail = observation.get("retail_release") or {}
    if retail.get("manifest_verified") is False:
        return True
    update_check = retail.get("update_check") or {}
    if update_check.get("status") == "error":
        return True
    return False


def derive_status(*, online: bool, observation: dict[str, Any] | None) -> str:
    if not online:
        return "offline"
    if observation is not None:
        observed_protocol = observation.get("protocol_version")
        if isinstance(observed_protocol, int) and observed_protocol > PROTOCOL_VERSION:
            return "incompatible"
    if _has_degraded_signal(observation):
        return "degraded"
    return "online"
