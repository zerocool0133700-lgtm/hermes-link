from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

import pytest

from hermes_link import authorization
from hermes_link.crypto import sign_request
from hermes_link.hub import HubHTTPServer, HubStore, make_hub_handler
from hermes_link.models import PairingRecord
from hermes_link.store import LinkStore

from tests.test_hub import request as hub_request
from tests.test_server import request as link_request
from tests.test_server import signed_headers, start_server


# ---------------------------------------------------------------------------
# Case 1: unit-level None/[]/list semantics
# ---------------------------------------------------------------------------


def test_none_grant_authorizes_nothing():
    for capability in authorization.CAPABILITIES:
        assert authorization.is_authorized(None, capability) is False


def test_empty_grant_authorizes_nothing():
    for capability in authorization.CAPABILITIES:
        assert authorization.is_authorized([], capability) is False


def test_explicit_grant_authorizes_only_listed_capabilities():
    granted = ["node.read", "profiles.read"]
    assert authorization.is_authorized(granted, "node.read") is True
    assert authorization.is_authorized(granted, "profiles.read") is True
    assert authorization.is_authorized(granted, "tasks.dispatch") is False


def test_unknown_capability_raises_value_error():
    with pytest.raises(ValueError):
        authorization.is_authorized(None, "not.a.real.capability")
    with pytest.raises(ValueError):
        authorization.is_authorized(["node.read"], "not.a.real.capability")


def test_monitoring_read_capability_is_known_and_denied_by_none():
    assert "monitoring.read" in authorization.CAPABILITIES
    assert authorization.is_authorized(None, "monitoring.read") is False
    assert authorization.is_authorized([], "monitoring.read") is False


# ---------------------------------------------------------------------------
# Case 2: bundles must exactly match docs/node-roles-and-capabilities.md sec. 2
# ---------------------------------------------------------------------------


_DOCUMENTED_BUNDLES = {
    "retail-observer": {
        "node.read",
        "profiles.read",
        "tasks.read-own",
        "introspection.plugins",
        "introspection.sessions",
        "introspection.release",
        "release.check",
        "monitoring.read",
    },
    "retail-operator": {
        "node.read",
        "profiles.read",
        "tasks.read-own",
        "introspection.plugins",
        "introspection.sessions",
        "introspection.release",
        "release.check",
        "monitoring.read",
        "remediation.restart-service",
    },
    "release-operator": {
        "node.read",
        "profiles.read",
        "tasks.read-own",
        "introspection.plugins",
        "introspection.sessions",
        "introspection.release",
        "release.check",
        "monitoring.read",
        "remediation.restart-service",
        "release.stage",
        "release.activate",
    },
    "development-worker": {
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
    },
}


def test_bundles_exactly_match_documented_sets():
    assert set(authorization.BUNDLES) == set(_DOCUMENTED_BUNDLES)
    for name, expected in _DOCUMENTED_BUNDLES.items():
        assert set(authorization.BUNDLES[name]) == expected, name


def test_bundle_capabilities_are_all_known():
    for capabilities in authorization.BUNDLES.values():
        assert capabilities <= authorization.CAPABILITIES


# ---------------------------------------------------------------------------
# Case 3: explicit empty grant -> true default-deny at the HTTP layer (direct mode)
# ---------------------------------------------------------------------------


def test_empty_grant_peer_gets_403_on_capability_gated_endpoint(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    store = LinkStore(tmp_path / "link.db")
    store.upsert_pairing(PairingRecord("box-empty", "http://127.0.0.1:9997", "secret-empty", "dispatch", granted_capabilities=[]))
    try:
        headers = sign_request("box-empty", "secret-empty", "GET", "/profiles", b"")
        try:
            link_request("GET", base + "/profiles", headers=headers)
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
            body = json.loads(exc.read().decode())
            assert body["error"] == "missing capability"
            assert body["capability"] == "profiles.read"
        else:
            raise AssertionError("empty-grant peer should be denied /profiles")
    finally:
        server.shutdown()


# ---------------------------------------------------------------------------
# Case 4: retail-observer bundle allows introspection.release, denies tasks.dispatch
# ---------------------------------------------------------------------------


def test_retail_observer_bundle_allows_release_denies_dispatch(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    store = LinkStore(tmp_path / "link.db")
    store.upsert_pairing(
        PairingRecord(
            "box-observer",
            "http://127.0.0.1:9996",
            "secret-observer",
            "dispatch",
            granted_capabilities=sorted(authorization.BUNDLES["retail-observer"]),
        )
    )
    try:
        headers = sign_request("box-observer", "secret-observer", "GET", "/introspect/update", b"")
        status, data = link_request("GET", base + "/introspect/update", headers=headers)
        assert status == 200
        assert data["kind"] == "update"

        body = {"prompt": "hello"}
        raw = json.dumps(body).encode()
        dispatch_headers = sign_request("box-observer", "secret-observer", "POST", "/tasks", raw)
        try:
            link_request("POST", base + "/tasks", body, dispatch_headers)
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
            body_out = json.loads(exc.read().decode())
            assert body_out["error"] == "missing capability"
            assert body_out["capability"] == "tasks.dispatch"
        else:
            raise AssertionError("retail-observer bundle must not include tasks.dispatch")
    finally:
        server.shutdown()


# ---------------------------------------------------------------------------
# Case 5: a freshly-completed /pair/complete peer defaults to deny (direct mode)
# ---------------------------------------------------------------------------


def test_freshly_paired_peer_defaults_to_deny(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch, pairing_enabled=True, pairing_token_ttl_seconds=300)
    try:
        status, started = link_request("POST", base + "/pair/start", {})
        assert status == 200
        token = started["pairing_token"]

        body = {"pairing_token": token, "node_id": "new-peer", "base_url": "http://127.0.0.1:9995"}
        status, completed = link_request("POST", base + "/pair/complete", body)
        assert status == 200
        shared_secret = completed["shared_secret"]

        headers = sign_request("new-peer", shared_secret, "GET", "/profiles", b"")
        try:
            link_request("GET", base + "/profiles", headers=headers)
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
            body_out = json.loads(exc.read().decode())
            assert body_out["error"] == "missing capability"
        else:
            raise AssertionError("freshly paired peer should default to deny")
    finally:
        server.shutdown()


# ---------------------------------------------------------------------------
# Case 6: a freshly-/enroll-ed hub node defaults to deny (hub mode)
# ---------------------------------------------------------------------------


def _start_hub(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    server = HubHTTPServer(("127.0.0.1", 0), make_hub_handler(store))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}", store


def test_freshly_enrolled_hub_node_defaults_to_deny(tmp_path):
    server, base, store = _start_hub(tmp_path)
    try:
        token = store.create_enrollment_token("fresh-node", ttl_seconds=300)["token"]
        status, data = hub_request(
            "POST",
            base + "/enroll",
            {"token": token, "node_id": "fresh-node", "display_name": "Fresh Node", "base_url": "poll://fresh-node"},
        )
        assert status == 200
        node_token = data["node_token"]

        status, data = hub_request("GET", base + "/nodes", token=node_token)
        assert status == 403
        assert data["error"] == "missing capability"
        assert data["capability"] == "node.read"
    finally:
        server.shutdown()


# ---------------------------------------------------------------------------
# Case 7: a pre-existing/legacy peer with no explicit grant is denied.
# ---------------------------------------------------------------------------


def test_legacy_peer_with_none_grant_is_denied(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    store = LinkStore(tmp_path / "link.db")
    store.upsert_pairing(PairingRecord("box-a", "http://127.0.0.1:9999", "secret", "dispatch"))
    try:
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            link_request("GET", base + "/profiles", headers=signed_headers("GET", "/profiles"))
        assert exc_info.value.code == 403
    finally:
        server.shutdown()


# ---------------------------------------------------------------------------
# Case 8: capability presence does not bypass ownership.
# ---------------------------------------------------------------------------


def test_capability_present_but_wrong_owner_still_gets_403(tmp_path, monkeypatch):
    server, base = start_server(tmp_path, monkeypatch)
    store = LinkStore(tmp_path / "link.db")
    store.upsert_pairing(
        PairingRecord("box-c", "http://127.0.0.1:9998", "secret-c", "dispatch", granted_capabilities=["tasks.read-own"])
    )
    try:
        body = {"prompt": "hello remote", "options": {"timeout_seconds": 5}}
        raw = json.dumps(body).encode()
        status, task = link_request("POST", base + "/tasks", body, signed_headers("POST", "/tasks", raw))
        assert status == 200
        task_id = task["task_id"]

        other_headers = sign_request("box-c", "secret-c", "GET", f"/tasks/{task_id}", b"")
        try:
            link_request("GET", base + f"/tasks/{task_id}", headers=other_headers)
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
            body_out = json.loads(exc.read().decode())
            assert body_out["error"] == "forbidden"
        else:
            raise AssertionError("box-c has tasks.read-own but is not the owner; must still be forbidden")
    finally:
        server.shutdown()
