"""Default-deny capability authorization.

This module implements request-time enforcement for the capability vocabulary
and policy bundles documented in `docs/node-roles-and-capabilities.md`. It does
not know about HTTP, pairing records, or hub nodes -- callers pass in whatever
`granted` list they have (or `None`) and get a yes/no answer.

Semantics of the `granted` list:

- `None` or `[]`     -> default-deny. Every capability check fails. Legacy
                        records must be explicitly assigned a role after the
                        migration; pairing alone never grants authority.
- `[...]` (non-empty) -> only the listed capabilities are authorized.
"""

from __future__ import annotations

# The full capability vocabulary. Names are stable; do not invent new ones
# here -- add to docs/node-roles-and-capabilities.md section 1 first.
CAPABILITIES: frozenset[str] = frozenset(
    {
        "node.read",
        "profiles.read",
        "tasks.dispatch",
        "tasks.read-own",
        "tasks.cancel-own",
        "introspection.plugins",
        "introspection.sessions",
        "introspection.release",
        "files.send",
        "files.read-own",
        "remediation.restart-service",
        "release.check",
        "release.stage",
        "release.activate",
        "development.dispatch",
        "monitoring.read",
    }
)

_RETAIL_OBSERVER: frozenset[str] = frozenset(
    {
        "node.read",
        "profiles.read",
        "tasks.read-own",
        "introspection.plugins",
        "introspection.sessions",
        "introspection.release",
        "release.check",
        "monitoring.read",
    }
)
_RETAIL_OPERATOR: frozenset[str] = _RETAIL_OBSERVER | {"remediation.restart-service"}
_RELEASE_OPERATOR: frozenset[str] = _RETAIL_OPERATOR | {"release.stage", "release.activate"}
_DEVELOPMENT_WORKER: frozenset[str] = frozenset(
    {
        "node.read",
        "profiles.read",
        "tasks.dispatch",
        "tasks.read-own",
        "tasks.cancel-own",
        "development.dispatch",
        "files.send",
        "files.read-own",
        "introspection.plugins",
        "introspection.sessions",
    }
)

# Named policy bundles, flattened to their full capability sets. Bundle names
# are a code-level preset only -- they are never persisted; a grant is always
# stored as an explicit flattened capability list.
BUNDLES: dict[str, frozenset[str]] = {
    "retail-observer": _RETAIL_OBSERVER,
    "retail-operator": _RETAIL_OPERATOR,
    "release-operator": _RELEASE_OPERATOR,
    "development-worker": _DEVELOPMENT_WORKER,
}


def is_authorized(granted: list[str] | None, capability: str) -> bool:
    """Return True if `granted` authorizes `capability`.

    Raises ValueError if `capability` is not a known member of CAPABILITIES --
    this is a code-correctness guard against typos in caller code, not
    validation of user input.
    """
    if capability not in CAPABILITIES:
        raise ValueError(f"unknown capability: {capability!r}")
    return capability in (granted or [])
