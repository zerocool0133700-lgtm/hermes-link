from __future__ import annotations

import json
from typing import Any

from .models import LinkTask, NodeRecord

# Wire protocol version. Bump when the request/response contract changes in a way
# that is not backward compatible. See docs/protocol-v1.md.
PROTOCOL_VERSION = 1

# Optional request header a client MAY send to declare the protocol version it
# speaks. A server rejects requests whose declared version is newer than its own.
PROTOCOL_VERSION_HEADER = "X-Hermes-Link-Protocol-Version"


def parse_json_body(body: bytes) -> dict[str, Any]:
    try:
        data = json.loads((body or b"{}").decode())
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid json: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("invalid json: expected object")
    return data


def json_bytes(data: dict[str, Any], status: int = 200) -> bytes:
    # Stamp every response with the protocol version at this single choke point so
    # both server.py and hub.py pick it up without touching each handler branch.
    payload = {**data, "protocol_version": PROTOCOL_VERSION}
    return json.dumps(payload, sort_keys=True).encode() + b"\n"


def _text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if value is None:
        return ""
    return str(value)


def json_response(handler, status: int, data: dict[str, Any]) -> None:
    payload = json_bytes(data)
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(payload)))
    handler.end_headers()
    handler.wfile.write(payload)


def negotiate_protocol_version(handler) -> bool:
    """Enforce request-side protocol compatibility for an HTTP handler.

    Returns True if the request may proceed. If the client sent
    ``X-Hermes-Link-Protocol-Version`` with an integer value newer than this
    server understands, a 409 error response is written and False is returned.
    An absent, equal, older, or unparseable header proceeds normally (additive:
    existing callers that send no header are unaffected).
    """
    raw = handler.headers.get(PROTOCOL_VERSION_HEADER)
    if raw is None:
        return True
    try:
        client_version = int(raw)
    except (TypeError, ValueError):
        return True
    if client_version > PROTOCOL_VERSION:
        json_response(
            handler,
            409,
            {
                "error": "incompatible protocol version",
                "server_protocol_version": PROTOCOL_VERSION,
                "client_protocol_version": client_version,
            },
        )
        return False
    return True


def node_public_dict(node: NodeRecord) -> dict[str, Any]:
    return {"node_id": node.node_id, "display_name": node.display_name, "base_url": node.base_url, "capabilities": node.capabilities}


def profile_public_dict(node: NodeRecord, profile: str) -> dict[str, Any]:
    capabilities = node.capabilities or {}
    sessions = capabilities.get("sessions") or {}
    files = capabilities.get("files") or {}
    return {
        "remote_profile_id": f"link:{node.node_id}/{profile}",
        "node_id": node.node_id,
        "node_display_name": node.display_name,
        "profile": profile,
        "display_name": f"{node.display_name} / {profile}",
        "capabilities": {
            "chat": True,
            "sessions": bool(sessions.get("chat") or sessions.get("list")),
            "files": bool(files.get("send") or files.get("receive") or files.get("return_artifacts")),
        },
    }


def profiles_public_dict(node: NodeRecord) -> dict[str, Any]:
    capabilities = node.capabilities or {}
    profiles = capabilities.get("profiles") or ["default"]
    return {
        "kind": "profiles",
        "node_id": node.node_id,
        "node_display_name": node.display_name,
        "profiles": [profile_public_dict(node, str(profile)) for profile in profiles],
    }


def task_public_dict(task: LinkTask, include_result: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "task_id": task.task_id,
        "peer_node_id": task.peer_node_id,
        "status": task.status,
        "created_at": task.created_at,
        "started_at": task.started_at,
        "finished_at": task.finished_at,
        "exit_code": task.exit_code,
    }
    if include_result:
        data.update({"stdout": _text(task.stdout), "stderr": _text(task.stderr)})
    return data
