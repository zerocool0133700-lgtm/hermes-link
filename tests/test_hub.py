from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import threading
import time
import urllib.error
import urllib.request

import pytest

from hermes_link.crypto import sign_request, verify_request_signature
from hermes_link.hub import HubStore, StaleLease, make_hub_handler, HubHTTPServer


def request(method, url, data=None, token=None, headers=None):
    body = None if data is None else json.dumps(data, sort_keys=True).encode()
    headers = dict(headers or {})
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode())


def start_hub(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    server = HubHTTPServer(("127.0.0.1", 0), make_hub_handler(store))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}", store


def make_fake_hermes(tmp_path: Path):
    fake = tmp_path / "hermes"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "print('fake-hermes:' + ' '.join(sys.argv[1:]))\n"
    )
    fake.chmod(0o755)
    return fake


def make_sleepy_fake_hermes(tmp_path: Path):
    fake = tmp_path / "sleepy-hermes"
    marker = tmp_path / "sleepy-started"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import pathlib, sys, time\n"
        f"pathlib.Path({str(marker)!r}).write_text('started')\n"
        "print('sleepy-hermes:' + ' '.join(sys.argv[1:]), flush=True)\n"
        "time.sleep(30)\n"
        "print('sleepy-hermes:done', flush=True)\n"
    )
    fake.chmod(0o755)
    return fake, marker


def test_hub_enroll_registers_node_and_alias_with_one_time_token(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        token = store.create_enrollment_token("jarvis", ttl_seconds=300, aliases=["windows-box"])["token"]
        status, data = request(
            "POST",
            base + "/enroll",
            {"token": token, "node_id": "jarvis", "display_name": "JARVIS", "base_url": "poll://jarvis", "capabilities": {"profiles": ["default"]}},
        )
        assert status == 200
        assert data["node"]["node_id"] == "jarvis"
        assert data["node_token"]
        assert store.resolve_node_id("windows-box") == "jarvis"
        assert store.consume_enrollment_token(token)[0] is False
    finally:
        server.shutdown()


def test_hub_relay_task_lifecycle_creates_claimable_task_and_result(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        jarvis_token = store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, aliases=["windows-box"])
        dave_token = store.register_node("dave-ellie-labs", "Dave", "poll://dave", {}, aliases=[])

        status, task = request("POST", base + "/tasks", {"to_node_id": "windows-box", "prompt": "hello", "options": {"profile": "default"}}, token=dave_token)
        assert status == 200
        assert task["to_node_id"] == "jarvis"
        task_id = task["task_id"]

        status, claim = request("POST", base + "/tasks/claim", {}, token=jarvis_token)
        assert status == 200
        assert claim["task"]["task_id"] == task_id
        assert claim["task"]["prompt"] == "hello"

        status, result = request(
            "POST",
            base + f"/tasks/{task_id}/result",
            {
                "status": "succeeded",
                "exit_code": 0,
                "stdout": "ok",
                "stderr": "",
                "lease_id": claim["task"]["lease_id"],
            },
            token=jarvis_token,
        )
        assert status == 200
        assert result["status"] == "succeeded"

        status, fetched = request("GET", base + f"/tasks/{task_id}/result", token=dave_token)
        assert status == 200
        assert fetched["stdout"] == "ok"
    finally:
        server.shutdown()


def test_hub_store_claim_task_grants_lease_owner_and_expiry(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    store.register_node("dave", "Dave", "poll://dave", {}, aliases=[])
    store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, aliases=[])
    store.create_task("dave", "jarvis", "hello", {})

    claimed = store.claim_task("jarvis", lease_seconds=60)

    assert claimed["status"] == "running"
    assert claimed["lease_owner"] == "jarvis"
    assert claimed["lease_id"]
    assert claimed["lease_expires_at"] > claimed["claimed_at"]


def test_hub_store_claim_task_does_not_reassign_task_with_unexpired_lease(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    store.register_node("dave", "Dave", "poll://dave", {}, aliases=[])
    store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, aliases=[])
    task = store.create_task("dave", "jarvis", "hello", {})
    first = store.claim_task("jarvis", lease_seconds=300)

    again = store.claim_task("jarvis")

    assert again is None
    still_leased = store.get_task(task["task_id"])
    assert still_leased["lease_id"] == first["lease_id"]


def test_hub_store_recovers_abandoned_task_after_lease_expiry_and_reassigns_new_lease(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    store.register_node("dave", "Dave", "poll://dave", {}, aliases=[])
    store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, aliases=[])
    task = store.create_task("dave", "jarvis", "hello", {})
    first = store.claim_task("jarvis", lease_seconds=1)

    expired = (datetime.now(timezone.utc) - timedelta(seconds=5)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    with store._connect() as conn:
        conn.execute("update hub_tasks set lease_expires_at=? where task_id=?", (expired, task["task_id"]))

    recovered_claim = store.claim_task("jarvis", lease_seconds=300)

    assert recovered_claim is not None
    assert recovered_claim["task_id"] == task["task_id"]
    assert recovered_claim["lease_id"] != first["lease_id"]
    assert recovered_claim["status"] == "running"


def test_hub_store_finish_task_rejects_stale_lease_after_recovery_reassignment(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    store.register_node("dave", "Dave", "poll://dave", {}, aliases=[])
    store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, aliases=[])
    task = store.create_task("dave", "jarvis", "hello", {})
    stale = store.claim_task("jarvis", lease_seconds=1)

    expired = (datetime.now(timezone.utc) - timedelta(seconds=5)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    with store._connect() as conn:
        conn.execute("update hub_tasks set lease_expires_at=? where task_id=?", (expired, task["task_id"]))
    fresh = store.claim_task("jarvis", lease_seconds=300)
    assert fresh["lease_id"] != stale["lease_id"]

    # The original (now-abandoned) worker wakes up and submits its result using
    # its stale lease -- this must not clobber the fresh attempt's eventual result.
    try:
        store.finish_task(task["task_id"], "jarvis", "succeeded", 0, "late duplicate", "", lease_id=stale["lease_id"])
        assert False, "expected StaleLease to be raised"
    except StaleLease:
        pass

    still_running = store.get_task(task["task_id"])
    assert still_running["status"] == "running"
    assert still_running["lease_id"] == fresh["lease_id"]

    finished = store.finish_task(task["task_id"], "jarvis", "succeeded", 0, "real result", "", lease_id=fresh["lease_id"])
    assert finished["status"] == "succeeded"
    assert finished["stdout"] == "real result"


def test_hub_store_finish_task_is_idempotent_for_repeated_submission_with_matching_lease(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    store.register_node("dave", "Dave", "poll://dave", {}, aliases=[])
    store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, aliases=[])
    task = store.create_task("dave", "jarvis", "hello", {})
    claimed = store.claim_task("jarvis", lease_seconds=300)

    first = store.finish_task(task["task_id"], "jarvis", "succeeded", 0, "ok", "", lease_id=claimed["lease_id"])
    second = store.finish_task(task["task_id"], "jarvis", "succeeded", 0, "ok", "", lease_id=claimed["lease_id"])

    assert first == second
    assert second["status"] == "succeeded"
    assert second["stdout"] == "ok"


def test_hub_store_finish_task_requires_active_lease_id(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    store.register_node("dave", "Dave", "poll://dave", {}, aliases=[])
    store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, aliases=[])
    task = store.create_task("dave", "jarvis", "hello", {})
    store.claim_task("jarvis", lease_seconds=300)

    with pytest.raises(StaleLease):
        store.finish_task(task["task_id"], "jarvis", "succeeded", 0, "ok", "")


def test_hub_claim_endpoint_returns_lease_id_and_result_rejects_mismatched_lease(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        jarvis_token = store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, aliases=[])
        dave_token = store.register_node("dave", "Dave", "poll://dave", {}, aliases=[])

        _status, task = request("POST", base + "/tasks", {"to_node_id": "jarvis", "prompt": "hello", "options": {}}, token=dave_token)
        status, claim = request("POST", base + "/tasks/claim", {}, token=jarvis_token)
        assert status == 200
        assert claim["task"]["lease_id"]

        status, rejected = request(
            "POST",
            base + f"/tasks/{task['task_id']}/result",
            {"status": "succeeded", "exit_code": 0, "stdout": "wrong lease", "stderr": "", "lease_id": "not-the-real-lease"},
            token=jarvis_token,
        )
        assert status == 409

        status, accepted = request(
            "POST",
            base + f"/tasks/{task['task_id']}/result",
            {"status": "succeeded", "exit_code": 0, "stdout": "ok", "stderr": "", "lease_id": claim["task"]["lease_id"]},
            token=jarvis_token,
        )
        assert status == 200
        assert accepted["stdout"] == "ok"
    finally:
        server.shutdown()


def test_hub_worker_once_grants_lease_scaled_to_timeout_and_submits_matching_lease_id(tmp_path, monkeypatch):
    from hermes_link import hub as hub_module

    fake = make_fake_hermes(tmp_path)
    monkeypatch.setenv("HERMES_LINK_HERMES_BIN", str(fake))
    server, base, store = start_hub(tmp_path)
    try:
        jarvis_token = store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, aliases=[])
        dave_token = store.register_node("dave", "Dave", "poll://dave", {}, aliases=[])
        _status, task = request("POST", base + "/tasks", {"to_node_id": "jarvis", "prompt": "hello", "options": {}}, token=dave_token)

        calls = []
        real_request = hub_module.hub_json_request

        def spy(method, url, data=None, token=None, timeout=30):
            calls.append((method, url, data))
            return real_request(method, url, data, token=token, timeout=timeout)

        monkeypatch.setattr(hub_module, "hub_json_request", spy)

        assert hub_module.hub_worker_once(base, jarvis_token, max_timeout_seconds=30) is True

        claim_call = next(c for c in calls if c[1].endswith("/tasks/claim"))
        assert claim_call[2]["lease_seconds"] > 30

        result_call = next(c for c in calls if c[1].endswith("/result"))
        assert result_call[2]["lease_id"]

        status, fetched = request("GET", base + f"/tasks/{task['task_id']}/result", token=dave_token)
        assert status == 200
        assert fetched["lease_id"] == result_call[2]["lease_id"]
    finally:
        server.shutdown()


def test_hub_worker_once_claims_task_runs_hermes_and_submits_result(tmp_path, monkeypatch):
    from hermes_link.hub import hub_worker_once

    fake = make_fake_hermes(tmp_path)
    monkeypatch.setenv("HERMES_LINK_HERMES_BIN", str(fake))
    server, base, store = start_hub(tmp_path)
    try:
        jarvis_token = store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, aliases=[])
        dave_token = store.register_node("dave", "Dave", "poll://dave", {}, aliases=[])
        _status, task = request("POST", base + "/tasks", {"to_node_id": "jarvis", "prompt": "hello worker", "options": {"profile": "default"}}, token=dave_token)

        assert hub_worker_once(base, jarvis_token, max_timeout_seconds=30) is True

        _status, result = request("GET", base + f"/tasks/{task['task_id']}/result", token=dave_token)
        assert result["status"] == "succeeded"
        assert "--profile default chat -q hello worker" in result["stdout"]
    finally:
        server.shutdown()


def test_hub_worker_loop_stops_gracefully_via_stop_event(monkeypatch):
    from hermes_link import hub as hub_module

    monkeypatch.setattr(hub_module, "hub_worker_once", lambda *a, **k: False)
    monkeypatch.setattr(hub_module, "hub_json_request", lambda *a, **k: {"ok": True})
    stop_event = threading.Event()

    thread = threading.Thread(target=hub_module.hub_worker_loop, args=("http://example.invalid", "tok"), kwargs={"poll_interval": 0.05, "stop_event": stop_event})
    thread.start()
    time.sleep(0.2)
    stop_event.set()
    thread.join(timeout=3)

    assert not thread.is_alive()


def test_hub_worker_loop_returns_gracefully_on_keyboard_interrupt(monkeypatch):
    from hermes_link import hub as hub_module

    def raise_interrupt(*args, **kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr(hub_module, "hub_worker_once", raise_interrupt)

    # Must return normally rather than propagate -- this is what makes Ctrl-C at
    # the CLI a graceful shutdown instead of an ugly traceback.
    hub_module.hub_worker_loop("http://example.invalid", "tok", poll_interval=0.01)


def test_hub_worker_loop_continues_after_repeated_failures_with_growing_jittered_backoff(monkeypatch):
    from hermes_link import hub as hub_module

    call_count = {"n": 0}
    stop_event = threading.Event()

    def flaky_once(*args, **kwargs):
        call_count["n"] += 1
        if call_count["n"] >= 5:
            stop_event.set()
            return False
        raise urllib.error.URLError("simulated DNS/TLS/HTTP failure")

    sleeps: list[float] = []

    def fake_sleep(seconds, event):
        sleeps.append(seconds)

    monkeypatch.setattr(hub_module, "hub_worker_once", flaky_once)
    monkeypatch.setattr(hub_module, "hub_json_request", lambda *a, **k: {"ok": True})
    monkeypatch.setattr(hub_module, "_sleep_or_stop", fake_sleep)

    # Must not crash/propagate despite hub_worker_once raising repeatedly.
    hub_module.hub_worker_loop("http://example.invalid", "tok", poll_interval=1.0, max_backoff_seconds=8.0, stop_event=stop_event)

    assert call_count["n"] == 5
    assert len(sleeps) >= 3
    # Backoff should grow (allowing for jitter, each sleep is at least half of
    # a naive doubling sequence starting at poll_interval) and stay capped.
    assert sleeps[0] >= 0.5
    assert sleeps[1] >= 1.0
    assert sleeps[2] >= 2.0
    assert all(s <= 8.0 for s in sleeps)


def test_hub_worker_loop_attaches_observation_to_idle_heartbeat(monkeypatch):
    from hermes_link import hub as hub_module

    monkeypatch.setattr(hub_module, "hub_worker_once", lambda *a, **k: False)
    captured = {}

    def fake_hub_json_request(method, url, data=None, token=None, timeout=30):
        if url.endswith("/heartbeat"):
            captured["data"] = data
        return {"ok": True}

    monkeypatch.setattr(hub_module, "hub_json_request", fake_hub_json_request)
    stop_event = threading.Event()

    def provider():
        stop_event.set()
        return {"kind": "monitoring", "host": {"uptime_seconds": 42}}

    hub_module.hub_worker_loop("http://example.invalid", "tok", poll_interval=0.01, stop_event=stop_event, observation_provider=provider)

    assert captured["data"]["observation"]["host"]["uptime_seconds"] == 42


def test_hub_worker_loop_swallows_observation_provider_errors(monkeypatch):
    from hermes_link import hub as hub_module

    monkeypatch.setattr(hub_module, "hub_worker_once", lambda *a, **k: False)
    captured = {}

    def fake_hub_json_request(method, url, data=None, token=None, timeout=30):
        if url.endswith("/heartbeat"):
            captured["data"] = data
        return {"ok": True}

    monkeypatch.setattr(hub_module, "hub_json_request", fake_hub_json_request)
    stop_event = threading.Event()

    def broken_provider():
        stop_event.set()
        raise RuntimeError("collector exploded")

    hub_module.hub_worker_loop("http://example.invalid", "tok", poll_interval=0.01, stop_event=stop_event, observation_provider=broken_provider)

    assert captured["data"] == {}


def test_hub_worker_loop_without_provider_sends_empty_heartbeat_body(monkeypatch):
    from hermes_link import hub as hub_module

    monkeypatch.setattr(hub_module, "hub_worker_once", lambda *a, **k: False)
    captured = {}

    def fake_hub_json_request(method, url, data=None, token=None, timeout=30):
        if url.endswith("/heartbeat"):
            captured["data"] = data
        return {"ok": True}

    monkeypatch.setattr(hub_module, "hub_json_request", fake_hub_json_request)
    stop_event = threading.Event()

    def stop_after_first(seconds, event):
        stop_event.set()

    monkeypatch.setattr(hub_module, "_sleep_or_stop", stop_after_first)

    hub_module.hub_worker_loop("http://example.invalid", "tok", poll_interval=0.01, stop_event=stop_event)

    assert captured["data"] == {}


def test_hub_worker_once_uses_request_timeout_for_claim(tmp_path, monkeypatch):
    from hermes_link import hub as hub_module

    fake = make_fake_hermes(tmp_path)
    monkeypatch.setenv("HERMES_LINK_HERMES_BIN", str(fake))
    server, base, store = start_hub(tmp_path)
    try:
        jarvis_token = store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, aliases=[])
        calls = []
        real_request = hub_module.hub_json_request

        def spy(method, url, data=None, token=None, timeout=30):
            calls.append(timeout)
            return real_request(method, url, data, token=token, timeout=timeout)

        monkeypatch.setattr(hub_module, "hub_json_request", spy)

        hub_module.hub_worker_once(base, jarvis_token, max_timeout_seconds=30, request_timeout_seconds=7)

        assert calls[0] == 7
    finally:
        server.shutdown()


def test_hub_accepts_legacy_signed_worker_claim_after_enroll_shared_secret(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        token = store.create_enrollment_token("ellie-home2", ttl_seconds=300)["token"]
        shared_secret = "ellie-secret"
        status, data = request(
            "POST",
            base + "/enroll",
            {
                "token": token,
                "node_id": "ellie-home2",
                "display_name": "Hermes ellie-home2",
                "base_url": "http://192.168.1.225:8765",
                "capabilities": {},
                "shared_secret": shared_secret,
            },
        )
        assert status == 200
        assert data["hub_node_id"] == "dave-link-hub"
        assert data["shared_secret"] == shared_secret

        # Task 5: /enroll now grants zero capabilities by default (true
        # default-deny). This test is about the legacy signed-worker claim
        # path, not about capability enforcement, so grant the worker
        # capability it needs directly at the store layer, exactly as
        # documented for tests in the Task 5 design.
        store.register_node(
            "ellie-home2",
            "Hermes ellie-home2",
            "http://192.168.1.225:8765",
            {},
            shared_secret=shared_secret,
            granted_capabilities=["development.dispatch"],
        )

        body = {"node_id": "ellie-home2"}
        raw = json.dumps(body, sort_keys=True).encode()
        headers = sign_request("ellie-home2", shared_secret, "POST", "/claim", raw)
        status, claim = request("POST", base + "/claim", body, headers=headers)
        assert status == 200
        assert claim["task"] is None
    finally:
        server.shutdown()


def _enroll_signed_node(base, store, node_id, shared_secret):
    token = store.create_enrollment_token(node_id, ttl_seconds=300)["token"]
    status, data = request(
        "POST",
        base + "/enroll",
        {
            "token": token,
            "node_id": node_id,
            "display_name": f"Hermes {node_id}",
            "base_url": "http://192.168.1.225:8765",
            "capabilities": {},
            "shared_secret": shared_secret,
        },
    )
    assert status == 200
    # Task 5: /enroll now grants zero capabilities by default (true
    # default-deny). These legacy-signed-node tests are about the
    # signature/replay/claim mechanics, not capability enforcement, so grant
    # the worker capability directly at the store layer, exactly as
    # documented for tests in the Task 5 design.
    store.register_node(
        node_id,
        f"Hermes {node_id}",
        "http://192.168.1.225:8765",
        {},
        shared_secret=shared_secret,
        granted_capabilities=["development.dispatch"],
    )
    return data


def test_hub_rejects_byte_for_byte_replay_of_signed_request(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        shared_secret = "ellie-secret"
        _enroll_signed_node(base, store, "ellie-home3", shared_secret)
        body = {"node_id": "ellie-home3"}
        raw = json.dumps(body, sort_keys=True).encode()
        headers = sign_request("ellie-home3", shared_secret, "POST", "/claim", raw)

        status, claim = request("POST", base + "/claim", body, headers=headers)
        assert status == 200
        assert claim["task"] is None

        # Identical replay: same node_id, nonce, timestamp, and signature.
        status2, data2 = request("POST", base + "/claim", body, headers=headers)
        assert status2 == 401
        assert data2["error"] == "unauthorized"
    finally:
        server.shutdown()


def test_hub_rejects_signed_request_with_stale_timestamp(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        shared_secret = "ellie-secret"
        _enroll_signed_node(base, store, "ellie-home4", shared_secret)
        body = {"node_id": "ellie-home4"}
        raw = json.dumps(body, sort_keys=True).encode()
        stale_timestamp = int(time.time()) - 3600  # well outside the default 300s skew window
        headers = sign_request("ellie-home4", shared_secret, "POST", "/claim", raw, timestamp=stale_timestamp)

        status, data = request("POST", base + "/claim", body, headers=headers)
        assert status == 401
        assert data["error"] == "unauthorized"
    finally:
        server.shutdown()


def test_hub_store_record_nonce_is_atomic_under_concurrent_access(tmp_path):
    # Note: HubHTTPServer is a plain http.server.HTTPServer (no ThreadingMixIn),
    # so serve_forever() handles one connection at a time -- two client threads
    # hitting the HTTP endpoint can never actually call HubStore.record_nonce
    # concurrently; the second connection isn't even accepted until the first
    # is fully handled. That would only re-prove the byte-for-byte replay case
    # already covered above. To genuinely exercise the atomic
    # insert-with-IntegrityError-catch logic in HubStore.record_nonce, drive
    # two real threads directly into it (bypassing the serialized HTTP layer),
    # gated behind a threading.Barrier(2) so both threads call record_nonce at
    # effectively the same instant. Repeat several times with fresh nonces
    # since a single race attempt isn't guaranteed to overlap the SQLite
    # insert/commit window on every run.
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    node_id = "ellie-home5"

    for i in range(30):
        nonce = f"race-nonce-{i}"
        barrier = threading.Barrier(2)
        results: list[bool] = []
        lock = threading.Lock()

        def fire():
            barrier.wait()
            outcome = store.record_nonce(node_id, nonce)
            with lock:
                results.append(outcome)

        threads = [threading.Thread(target=fire) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert sorted(results) == [False, True], (
            f"iteration {i}: expected exactly one accepted and one rejected "
            f"call for the same (node_id, nonce), got {results!r}"
        )


def test_hub_store_prunes_expired_nonces_without_permitting_skew_window_replay(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()

    node_id = "ellie-home6"
    shared_secret = "ellie-secret"
    old_seen_at = (datetime.now(timezone.utc) - timedelta(seconds=700)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    with store._connect() as conn:
        conn.execute("insert into nonces(node_id, nonce, seen_at) values (?, ?, ?)", (node_id, "old-nonce", old_seen_at))

    # A later record_nonce call should prune rows well outside the skew window
    # (default max_skew_seconds=300, so anything older than 2x that is safe to drop).
    assert store.record_nonce(node_id, "new-nonce") is True

    with store._connect() as conn:
        pruned_row = conn.execute("select 1 from nonces where node_id=? and nonce=?", (node_id, "old-nonce")).fetchone()
    assert pruned_row is None

    # Even though the old nonce row is gone (so record_nonce alone would happily
    # accept it again), a replay using its original now-stale timestamp must still
    # be rejected by verify_request_signature's timestamp-skew check -- proving
    # pruning never opens a window for replay.
    stale_timestamp = int(time.time()) - 700
    body = {"node_id": node_id}
    raw = json.dumps(body, sort_keys=True).encode()
    headers = sign_request(node_id, shared_secret, "POST", "/claim", raw, timestamp=stale_timestamp, nonce="old-nonce")
    ok = verify_request_signature(shared_secret, "POST", "/claim", raw, headers, record_nonce=lambda nonce: store.record_nonce(node_id, nonce))
    assert ok is False


def test_hub_profiles_lists_mesh_targets_with_aliases(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        dave_token = store.register_node("dave", "Dave", "poll://dave", {"profiles": ["default"]}, aliases=[])
        store.register_node("jarvis", "JARVIS", "poll://jarvis", {"profiles": ["default", "work"]}, aliases=["windows-box"])

        status, data = request("GET", base + "/profiles", token=dave_token)
        assert status == 200
        profiles = {profile["id"]: profile for profile in data["profiles"]}
        assert "link:jarvis/default" in profiles
        assert "link:jarvis/work" in profiles
        assert profiles["link:jarvis/default"]["display_name"] == "JARVIS / default"
        assert profiles["link:jarvis/default"]["aliases"] == ["windows-box"]

        status, nodes = request("GET", base + "/nodes", token=dave_token)
        assert status == 200
        jarvis = next(node for node in nodes["nodes"] if node["node_id"] == "jarvis")
        assert jarvis["aliases"] == ["windows-box"]
    finally:
        server.shutdown()


def test_hub_profiles_mark_stale_nodes_offline_and_heartbeat_recovers(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        dave_token = store.register_node("dave", "Dave", "poll://dave", {"profiles": ["default"]}, aliases=[])
        jarvis_token = store.register_node("jarvis", "JARVIS", "poll://jarvis", {"profiles": ["default"]}, aliases=[])
        stale = (datetime.now(timezone.utc) - timedelta(minutes=10)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with store._connect() as conn:
            conn.execute("update nodes set last_seen_at=? where node_id='jarvis'", (stale,))

        status, data = request("GET", base + "/profiles", token=dave_token)
        assert status == 200
        jarvis = next(profile for profile in data["profiles"] if profile["id"] == "link:jarvis/default")
        assert jarvis["online"] is False
        assert jarvis["last_seen_age_seconds"] >= 90

        status, _heartbeat = request("POST", base + "/heartbeat", {}, token=jarvis_token)
        assert status == 200
        status, recovered = request("GET", base + "/profiles", token=dave_token)
        assert status == 200
        jarvis = next(profile for profile in recovered["profiles"] if profile["id"] == "link:jarvis/default")
        assert jarvis["online"] is True
        assert jarvis["last_seen_age_seconds"] is not None
        assert jarvis["last_seen_age_seconds"] < 90
    finally:
        server.shutdown()


def test_hub_chat_routes_link_profile_target_to_task(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        dave_token = store.register_node("dave", "Dave", "poll://dave", {"profiles": ["default"]}, aliases=[])
        jarvis_token = store.register_node("jarvis", "JARVIS", "poll://jarvis", {"profiles": ["default"]}, aliases=["windows-box"])

        status, data = request("POST", base + "/chat", {"target": "link:windows-box/default", "message": "hello mesh"}, token=dave_token)
        assert status == 200
        task = data["chat"]
        assert task["to_node_id"] == "jarvis"
        assert task["prompt"] == "hello mesh"
        assert task["options"]["profile"] == "default"

        status, claim = request("POST", base + "/tasks/claim", {}, token=jarvis_token)
        assert status == 200
        assert claim["task"]["task_id"] == task["task_id"]

        status, fetched = request("GET", base + f"/chat/{task['task_id']}", token=dave_token)
        assert status == 200
        assert fetched["chat"]["task_id"] == task["task_id"]
    finally:
        server.shutdown()


def test_hub_chat_cancel_marks_requester_task_cancelled_and_preserves_cancel_on_late_result(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        dave_token = store.register_node("dave", "Dave", "poll://dave", {"profiles": ["default"]}, aliases=[])
        jarvis_token = store.register_node("jarvis", "JARVIS", "poll://jarvis", {"profiles": ["default"]}, aliases=[])

        _status, data = request("POST", base + "/chat", {"target": "link:jarvis/default", "message": "slow mesh"}, token=dave_token)
        task_id = data["chat"]["task_id"]

        status, cancelled = request("POST", base + f"/chat/{task_id}/cancel", {}, token=dave_token)
        assert status == 200
        assert cancelled["chat"]["status"] == "cancelled"
        assert cancelled["chat"]["stderr"] == "Cancelled by requester"

        status, claim = request("POST", base + "/tasks/claim", {}, token=jarvis_token)
        assert status == 200
        assert claim["task"] is None

        status, late = request("POST", base + f"/tasks/{task_id}/result", {"status": "succeeded", "exit_code": 0, "stdout": "late", "stderr": ""}, token=jarvis_token)
        assert status == 200
        assert late["status"] == "cancelled"
        assert late["stdout"] == ""
    finally:
        server.shutdown()


def test_hub_worker_terminates_running_hermes_when_chat_is_cancelled(tmp_path, monkeypatch):
    from hermes_link.hub import hub_worker_once

    fake, marker = make_sleepy_fake_hermes(tmp_path)
    monkeypatch.setenv("HERMES_LINK_HERMES_BIN", str(fake))
    server, base, store = start_hub(tmp_path)
    try:
        dave_token = store.register_node("dave", "Dave", "poll://dave", {"profiles": ["default"]}, aliases=[])
        jarvis_token = store.register_node("jarvis", "JARVIS", "poll://jarvis", {"profiles": ["default"]}, aliases=[])
        _status, data = request("POST", base + "/chat", {"target": "link:jarvis/default", "message": "slow mesh"}, token=dave_token)
        task_id = data["chat"]["task_id"]

        worker_result: dict[str, bool] = {}
        thread = threading.Thread(target=lambda: worker_result.setdefault("did_work", hub_worker_once(base, jarvis_token, max_timeout_seconds=60)))
        thread.start()

        deadline = time.monotonic() + 5
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert marker.exists()

        status, cancelled = request("POST", base + f"/chat/{task_id}/cancel", {}, token=dave_token)
        assert status == 200
        assert cancelled["chat"]["status"] == "cancelled"

        thread.join(timeout=8)
        assert not thread.is_alive()
        assert worker_result["did_work"] is True

        status, fetched = request("GET", base + f"/chat/{task_id}", token=dave_token)
        assert status == 200
        assert fetched["chat"]["status"] == "cancelled"
        assert "done" not in fetched["chat"]["stdout"]
    finally:
        server.shutdown()


def test_local_three_node_hub_smoke_profiles_chat_cancel_and_stale_state(tmp_path, monkeypatch):
    from hermes_link.hub import hub_worker_once

    fast_fake = make_fake_hermes(tmp_path)
    slow_fake, slow_marker = make_sleepy_fake_hermes(tmp_path)
    server, base, store = start_hub(tmp_path)
    try:
        dave_token = store.register_node("dave-ellie-labs", "Dave Ellie Labs", "poll://dave", {"profiles": ["default"]}, aliases=["dave"])
        ellie_token = store.register_node("ellie-home2", "Ellie Home2", "poll://ellie", {"profiles": ["default"]}, aliases=["ellie"])
        jarvis_token = store.register_node("jarvis", "JARVIS", "poll://jarvis", {"profiles": ["default", "voice"]}, aliases=["windows-box"])

        status, profiles_response = request("GET", base + "/profiles", token=dave_token)
        assert status == 200
        profiles = {profile["id"]: profile for profile in profiles_response["profiles"]}
        assert {"link:dave-ellie-labs/default", "link:ellie-home2/default", "link:jarvis/default", "link:jarvis/voice"}.issubset(profiles)
        assert profiles["link:jarvis/default"]["aliases"] == ["windows-box"]
        assert profiles["link:ellie-home2/default"]["online"] is True

        monkeypatch.setenv("HERMES_LINK_HERMES_BIN", str(fast_fake))
        _status, jarvis_chat = request("POST", base + "/chat", {"target": "link:windows-box/voice", "message": "hello jarvis voice"}, token=dave_token)
        _status, ellie_chat = request("POST", base + "/chat", {"target": "link:ellie/default", "message": "hello ellie"}, token=dave_token)
        assert hub_worker_once(base, jarvis_token, max_timeout_seconds=30) is True
        assert hub_worker_once(base, ellie_token, max_timeout_seconds=30) is True

        _status, jarvis_result = request("GET", base + f"/chat/{jarvis_chat['chat']['task_id']}", token=dave_token)
        _status, ellie_result = request("GET", base + f"/chat/{ellie_chat['chat']['task_id']}", token=dave_token)
        assert jarvis_result["chat"]["status"] == "succeeded"
        assert "--profile voice chat -q hello jarvis voice" in jarvis_result["chat"]["stdout"]
        assert ellie_result["chat"]["status"] == "succeeded"
        assert "--profile default chat -q hello ellie" in ellie_result["chat"]["stdout"]

        stale = (datetime.now(timezone.utc) - timedelta(minutes=10)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with store._connect() as conn:
            conn.execute("update nodes set last_seen_at=? where node_id='ellie-home2'", (stale,))
        _status, stale_profiles_response = request("GET", base + "/profiles", token=dave_token)
        stale_profiles = {profile["id"]: profile for profile in stale_profiles_response["profiles"]}
        assert stale_profiles["link:ellie-home2/default"]["online"] is False
        request("POST", base + "/heartbeat", {}, token=ellie_token)
        _status, recovered_profiles_response = request("GET", base + "/profiles", token=dave_token)
        recovered_profiles = {profile["id"]: profile for profile in recovered_profiles_response["profiles"]}
        assert recovered_profiles["link:ellie-home2/default"]["online"] is True

        monkeypatch.setenv("HERMES_LINK_HERMES_BIN", str(slow_fake))
        _status, slow_chat = request("POST", base + "/chat", {"target": "link:jarvis/default", "message": "slow cancellable"}, token=dave_token)
        slow_task_id = slow_chat["chat"]["task_id"]
        worker_result: dict[str, bool] = {}
        thread = threading.Thread(target=lambda: worker_result.setdefault("did_work", hub_worker_once(base, jarvis_token, max_timeout_seconds=60)))
        thread.start()
        deadline = time.monotonic() + 5
        while not slow_marker.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert slow_marker.exists()
        _status, cancelled = request("POST", base + f"/chat/{slow_task_id}/cancel", {}, token=dave_token)
        assert cancelled["chat"]["status"] == "cancelled"
        thread.join(timeout=8)
        assert not thread.is_alive()
        assert worker_result["did_work"] is True
        _status, final = request("GET", base + f"/chat/{slow_task_id}", token=dave_token)
        assert final["chat"]["status"] == "cancelled"
        assert "done" not in final["chat"]["stdout"]
    finally:
        server.shutdown()


def test_hub_oversized_body_is_rejected_with_413(tmp_path):
    from hermes_link.http_limits import HttpLimits

    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    server = HubHTTPServer(("127.0.0.1", 0), make_hub_handler(store, http_limits=HttpLimits(max_body_bytes=64)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        dave_token = store.register_node("dave-ellie-labs", "Dave", "poll://dave", {}, aliases=[])
        status, data = request("POST", base + "/tasks", {"to_node_id": "jarvis", "prompt": "x" * 500, "options": {}}, token=dave_token)
        assert status == 413
    finally:
        server.shutdown()


def test_hub_oversized_prompt_is_rejected_with_413(tmp_path):
    from hermes_link.http_limits import HttpLimits

    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    server = HubHTTPServer(("127.0.0.1", 0), make_hub_handler(store, http_limits=HttpLimits(max_prompt_bytes=8)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, aliases=[])
        dave_token = store.register_node("dave-ellie-labs", "Dave", "poll://dave", {}, aliases=[])
        status, data = request("POST", base + "/tasks", {"to_node_id": "jarvis", "prompt": "way too long for the limit", "options": {}}, token=dave_token)
        assert status == 413
    finally:
        server.shutdown()


def test_hub_oversized_result_output_is_rejected_with_413(tmp_path):
    from hermes_link.http_limits import HttpLimits

    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    server = HubHTTPServer(("127.0.0.1", 0), make_hub_handler(store, http_limits=HttpLimits(max_result_bytes=8, max_body_bytes=1024 * 1024)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        jarvis_token = store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, aliases=[])
        dave_token = store.register_node("dave-ellie-labs", "Dave", "poll://dave", {}, aliases=[])
        _status, task = request("POST", base + "/tasks", {"to_node_id": "jarvis", "prompt": "hi", "options": {}}, token=dave_token)
        task_id = task["task_id"]
        assert request("POST", base + "/tasks/claim", {}, token=jarvis_token)[0] == 200
        status, data = request(
            "POST",
            base + f"/tasks/{task_id}/result",
            {"status": "succeeded", "exit_code": 0, "stdout": "x" * 500, "stderr": ""},
            token=jarvis_token,
        )
        assert status == 413
    finally:
        server.shutdown()


def _hub_days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def test_hub_store_prune_nonces_removes_only_rows_older_than_cutoff(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    with store._connect() as conn:
        conn.execute("insert into nonces(node_id, nonce, seen_at) values (?, ?, ?)", ("node-a", "old", _hub_days_ago(10)))
        conn.execute("insert into nonces(node_id, nonce, seen_at) values (?, ?, ?)", ("node-a", "new", _hub_days_ago(0)))

    assert store.prune_nonces(older_than_days=7, dry_run=True) == 1
    with store._connect() as conn:
        assert conn.execute("select count(*) from nonces").fetchone()[0] == 2

    assert store.prune_nonces(older_than_days=7, dry_run=False) == 1
    with store._connect() as conn:
        remaining = {row["nonce"] for row in conn.execute("select nonce from nonces").fetchall()}
    assert remaining == {"new"}


def test_hub_store_prune_enrollment_tokens_removes_expired_and_used_but_keeps_active(tmp_path):
    from hermes_link.secrets import hash_token

    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    with store._connect() as conn:
        conn.execute(
            "insert into enrollment_tokens(token, allowed_node_id, aliases_json, created_at, expires_at, used_at) values (?, null, '[]', ?, ?, null)",
            (hash_token("expired-old"), _hub_days_ago(20), _hub_days_ago(10)),
        )
        conn.execute(
            "insert into enrollment_tokens(token, allowed_node_id, aliases_json, created_at, expires_at, used_at) values (?, null, '[]', ?, ?, ?)",
            (hash_token("used-old"), _hub_days_ago(20), _hub_days_ago(19), _hub_days_ago(10)),
        )
        conn.execute(
            "insert into enrollment_tokens(token, allowed_node_id, aliases_json, created_at, expires_at, used_at) values (?, null, '[]', ?, ?, null)",
            (hash_token("active"), _hub_days_ago(1), (datetime.now(timezone.utc) + timedelta(hours=1)).replace(microsecond=0).isoformat().replace("+00:00", "Z")),
        )

    assert store.prune_enrollment_tokens(older_than_days=7, dry_run=True) == 2
    ok, reason, _data = store.consume_enrollment_token("active")
    assert reason != "invalid"

    assert store.prune_enrollment_tokens(older_than_days=7, dry_run=False) == 2
    assert store.consume_enrollment_token("expired-old")[1] == "invalid"
    assert store.consume_enrollment_token("used-old")[1] == "invalid"


def test_hub_store_prune_hub_tasks_removes_only_terminal_tasks_older_than_cutoff(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    store.register_node("node-a", "Node A", "poll://node-a", {})
    store.register_node("node-b", "Node B", "poll://node-b", {})

    old_done = store.create_task("node-a", "node-b", "old prompt")
    with store._connect() as conn:
        conn.execute("update hub_tasks set status='succeeded', created_at=?, finished_at=? where task_id=?", (_hub_days_ago(60), _hub_days_ago(60), old_done["task_id"]))

    new_done = store.create_task("node-a", "node-b", "new prompt")
    with store._connect() as conn:
        conn.execute("update hub_tasks set status='failed', created_at=?, finished_at=? where task_id=?", (_hub_days_ago(1), _hub_days_ago(1), new_done["task_id"]))

    old_pending = store.create_task("node-a", "node-b", "old pending")
    with store._connect() as conn:
        conn.execute("update hub_tasks set created_at=? where task_id=?", (_hub_days_ago(60), old_pending["task_id"]))

    assert store.prune_hub_tasks(older_than_days=30, dry_run=True) == 1
    assert store.prune_hub_tasks(older_than_days=30, dry_run=False) == 1

    assert store.get_task(old_done["task_id"]) is None
    assert store.get_task(new_done["task_id"]) is not None
    assert store.get_task(old_pending["task_id"]) is not None


def test_hub_store_get_node_returns_single_node_or_none(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    assert store.get_node("nobody") is None
    store.register_node("jarvis", "JARVIS", "poll://jarvis", {"profiles": ["default"]})
    node = store.get_node("jarvis")
    assert node["node_id"] == "jarvis"
    assert "node_token" not in node
    assert "shared_secret" not in node


def test_hub_store_node_observation_round_trips_latest_only(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    assert store.get_node_observation("jarvis") is None

    store.save_node_observation("jarvis", {"kind": "monitoring"}, observed_at="2026-07-14T00:00:00Z")
    record = store.get_node_observation("jarvis")
    assert record == {"observation": {"kind": "monitoring"}, "observed_at": "2026-07-14T00:00:00Z"}

    store.save_node_observation("jarvis", {"kind": "monitoring", "host": {"uptime_seconds": 9}}, observed_at="2026-07-14T00:05:00Z")
    record = store.get_node_observation("jarvis")
    assert record["observation"]["host"]["uptime_seconds"] == 9
    assert record["observed_at"] == "2026-07-14T00:05:00Z"

    # A different node's observation stays independent.
    assert store.get_node_observation("someone-else") is None


def test_heartbeat_with_observation_persists_it(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        token = store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, granted_capabilities=["node.read"])
        status, data = request("POST", base + "/heartbeat", {"observation": {"kind": "monitoring", "host": {"uptime_seconds": 12}}}, token=token)
        assert status == 200
        record = store.get_node_observation("jarvis")
        assert record is not None
        assert record["observation"]["host"]["uptime_seconds"] == 12
    finally:
        server.shutdown()


def test_heartbeat_without_observation_does_not_touch_previous_observation(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        token = store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, granted_capabilities=["node.read"])
        store.save_node_observation("jarvis", {"kind": "monitoring", "host": {"uptime_seconds": 1}}, observed_at="2026-07-14T00:00:00Z")
        status, _data = request("POST", base + "/heartbeat", {}, token=token)
        assert status == 200
        record = store.get_node_observation("jarvis")
        assert record["observation"]["host"]["uptime_seconds"] == 1
    finally:
        server.shutdown()


def test_nodes_monitoring_endpoint_requires_capability(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        token = store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, granted_capabilities=[])
        status, data = request("GET", base + "/nodes/jarvis/monitoring", token=token)
        assert status == 403
        assert data["capability"] == "monitoring.read"
    finally:
        server.shutdown()


def test_nodes_monitoring_endpoint_returns_observation_and_derived_status(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        watcher_token = store.register_node("watcher", "Watcher", "poll://watcher", {}, granted_capabilities=["monitoring.read"])
        store.register_node("jarvis", "JARVIS", "poll://jarvis", {}, granted_capabilities=["node.read"])
        store.save_node_observation("jarvis", {"kind": "monitoring", "protocol_version": 1, "http_probes": [], "systemd_services": {}, "retail_release": {}}, observed_at="2026-07-14T00:00:00Z")

        status, data = request("GET", base + "/nodes/jarvis/monitoring", token=watcher_token)
        assert status == 200
        assert data["node_id"] == "jarvis"
        assert data["observed_at"] == "2026-07-14T00:00:00Z"
        assert data["status"] == "online"
    finally:
        server.shutdown()


def test_nodes_monitoring_endpoint_reports_offline_when_node_never_seen(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        watcher_token = store.register_node("watcher", "Watcher", "poll://watcher", {}, granted_capabilities=["monitoring.read"])
        store.register_node("ghost", "Ghost", "poll://ghost", {}, granted_capabilities=["node.read"])
        with store._connect() as conn:
            conn.execute("update nodes set last_seen_at=null where node_id='ghost'")

        status, data = request("GET", base + "/nodes/ghost/monitoring", token=watcher_token)
        assert status == 200
        assert data["status"] == "offline"
    finally:
        server.shutdown()


def test_nodes_monitoring_endpoint_404_for_unknown_node(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        watcher_token = store.register_node("watcher", "Watcher", "poll://watcher", {}, granted_capabilities=["monitoring.read"])
        status, data = request("GET", base + "/nodes/nobody/monitoring", token=watcher_token)
        assert status == 404
    finally:
        server.shutdown()
