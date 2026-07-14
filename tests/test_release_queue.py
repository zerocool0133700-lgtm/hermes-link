from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from hermes_link.hub import HubStore, InvalidReleaseOperation, StaleReleaseOperationLease, release_worker_once

from tests.test_hub import request, start_hub


# ---------------------------------------------------------------------------
# Store-level: create_release_operation -- validation, approval gating, idempotency
# ---------------------------------------------------------------------------


def _store(tmp_path) -> HubStore:
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()
    store.register_node("operator", "Operator", "poll://operator", {})
    store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {})
    return store


def test_create_release_operation_check_is_immediately_pending_and_claimable(tmp_path):
    store = _store(tmp_path)
    op = store.create_release_operation("operator", "retail-betty", "check")
    assert op["status"] == "pending"
    assert op["approval_state"] == "not_required"


def test_create_release_operation_stage_is_immediately_pending_and_claimable(tmp_path):
    store = _store(tmp_path)
    op = store.create_release_operation("operator", "retail-betty", "stage")
    assert op["status"] == "pending"
    assert op["approval_state"] == "not_required"


def test_create_release_operation_activate_requires_approval_before_claimable(tmp_path):
    store = _store(tmp_path)
    op = store.create_release_operation("operator", "retail-betty", "activate", version="v2026.07.14-1")
    assert op["status"] == "awaiting_approval"
    assert op["approval_state"] == "pending"


def test_create_release_operation_rollback_requires_approval_before_claimable(tmp_path):
    store = _store(tmp_path)
    op = store.create_release_operation("operator", "retail-betty", "rollback")
    assert op["status"] == "awaiting_approval"
    assert op["approval_state"] == "pending"


def test_create_release_operation_activate_without_version_raises(tmp_path):
    store = _store(tmp_path)
    with pytest.raises(InvalidReleaseOperation):
        store.create_release_operation("operator", "retail-betty", "activate")


def test_create_release_operation_activate_rejects_malformed_calver(tmp_path):
    store = _store(tmp_path)
    with pytest.raises(InvalidReleaseOperation):
        store.create_release_operation("operator", "retail-betty", "activate", version="latest")


def test_create_release_operation_check_rejects_version_argument(tmp_path):
    store = _store(tmp_path)
    with pytest.raises(InvalidReleaseOperation):
        store.create_release_operation("operator", "retail-betty", "check", version="v2026.07.14-1")


def test_create_release_operation_unknown_action_raises(tmp_path):
    store = _store(tmp_path)
    with pytest.raises(InvalidReleaseOperation):
        store.create_release_operation("operator", "retail-betty", "delete-everything")


def test_create_release_operation_unknown_target_raises_keyerror(tmp_path):
    store = _store(tmp_path)
    with pytest.raises(KeyError):
        store.create_release_operation("operator", "no-such-node", "check")


def test_create_release_operation_idempotency_key_returns_same_operation_on_repeat(tmp_path):
    store = _store(tmp_path)
    first = store.create_release_operation("operator", "retail-betty", "check", idempotency_key="req-1")
    second = store.create_release_operation("operator", "retail-betty", "check", idempotency_key="req-1")
    assert first["operation_id"] == second["operation_id"]


def test_create_release_operation_different_idempotency_key_creates_new_operation(tmp_path):
    store = _store(tmp_path)
    first = store.create_release_operation("operator", "retail-betty", "check", idempotency_key="req-1")
    second = store.create_release_operation("operator", "retail-betty", "check", idempotency_key="req-2")
    assert first["operation_id"] != second["operation_id"]


def test_create_release_operation_without_idempotency_key_always_creates_new(tmp_path):
    store = _store(tmp_path)
    first = store.create_release_operation("operator", "retail-betty", "check")
    second = store.create_release_operation("operator", "retail-betty", "check")
    assert first["operation_id"] != second["operation_id"]


# ---------------------------------------------------------------------------
# Approval
# ---------------------------------------------------------------------------


def test_approve_release_operation_transitions_to_pending_and_records_approver(tmp_path):
    store = _store(tmp_path)
    op = store.create_release_operation("operator", "retail-betty", "rollback")
    approved = store.approve_release_operation(op["operation_id"], "operator")
    assert approved["status"] == "pending"
    assert approved["approval_state"] == "approved"
    assert approved["approved_by"] == "operator"


def test_approve_release_operation_on_operation_not_requiring_approval_is_a_no_op(tmp_path):
    store = _store(tmp_path)
    op = store.create_release_operation("operator", "retail-betty", "check")
    result = store.approve_release_operation(op["operation_id"], "operator")
    assert result["status"] == "pending"
    assert result["approval_state"] == "not_required"


def test_approve_release_operation_unknown_id_returns_none(tmp_path):
    store = _store(tmp_path)
    assert store.approve_release_operation("relop_nope", "operator") is None


# ---------------------------------------------------------------------------
# Claim: target scoping, approval gating, per-action capability filtering, leases
# ---------------------------------------------------------------------------


def test_claim_release_operation_only_returns_ops_targeted_at_claiming_node(tmp_path):
    store = _store(tmp_path)
    store.register_node("retail-georgia", "Retail Georgia", "poll://retail-georgia", {})
    store.create_release_operation("operator", "retail-georgia", "check")
    claimed = store.claim_release_operation("retail-betty", granted_capabilities=["release.check"])
    assert claimed is None


def test_claim_release_operation_skips_ops_awaiting_approval(tmp_path):
    store = _store(tmp_path)
    store.create_release_operation("operator", "retail-betty", "rollback")
    claimed = store.claim_release_operation("retail-betty", granted_capabilities=["release.check", "release.activate"])
    assert claimed is None


def test_claim_release_operation_becomes_available_once_approved(tmp_path):
    store = _store(tmp_path)
    op = store.create_release_operation("operator", "retail-betty", "rollback")
    store.approve_release_operation(op["operation_id"], "operator")
    claimed = store.claim_release_operation("retail-betty", granted_capabilities=["release.activate"])
    assert claimed is not None
    assert claimed["operation_id"] == op["operation_id"]
    assert claimed["status"] == "running"


def test_claim_release_operation_filters_by_worker_capability(tmp_path):
    store = _store(tmp_path)
    stage_op = store.create_release_operation("operator", "retail-betty", "stage")
    # A worker holding only release.check must not be handed a release.stage
    # operation, even though it's the oldest pending op targeted at it.
    claimed = store.claim_release_operation("retail-betty", granted_capabilities=["release.check"])
    assert claimed is None
    still_pending = store.get_release_operation(stage_op["operation_id"])
    assert still_pending["status"] == "pending"


def test_claim_release_operation_picks_first_op_the_worker_is_authorized_for(tmp_path):
    store = _store(tmp_path)
    store.create_release_operation("operator", "retail-betty", "stage")
    check_op = store.create_release_operation("operator", "retail-betty", "check")
    claimed = store.claim_release_operation("retail-betty", granted_capabilities=["release.check"])
    assert claimed["operation_id"] == check_op["operation_id"]


def test_claim_release_operation_none_grant_is_denied(tmp_path):
    store = _store(tmp_path)
    store.create_release_operation("operator", "retail-betty", "stage")
    claimed = store.claim_release_operation("retail-betty", granted_capabilities=None)
    assert claimed is None


def test_claim_release_operation_grants_lease_owner_and_expiry(tmp_path):
    store = _store(tmp_path)
    store.create_release_operation("operator", "retail-betty", "check")
    claimed = store.claim_release_operation("retail-betty", granted_capabilities=["release.check"], lease_seconds=60)
    assert claimed["lease_owner"] == "retail-betty"
    assert claimed["lease_id"]
    assert claimed["lease_expires_at"] > claimed["claimed_at"]


def test_claim_release_operation_does_not_reassign_unexpired_lease(tmp_path):
    store = _store(tmp_path)
    store.create_release_operation("operator", "retail-betty", "check")
    first = store.claim_release_operation("retail-betty", granted_capabilities=["release.check"], lease_seconds=300)
    again = store.claim_release_operation("retail-betty", granted_capabilities=["release.check"])
    assert again is None
    assert first is not None


def test_claim_release_operation_recovers_abandoned_operation_after_lease_expiry(tmp_path):
    store = _store(tmp_path)
    op = store.create_release_operation("operator", "retail-betty", "check")
    first = store.claim_release_operation("retail-betty", granted_capabilities=["release.check"], lease_seconds=1)

    expired = (datetime.now(timezone.utc) - timedelta(seconds=5)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    with store._connect() as conn:
        conn.execute("update release_operations set lease_expires_at=? where operation_id=?", (expired, op["operation_id"]))

    recovered = store.claim_release_operation("retail-betty", granted_capabilities=["release.check"], lease_seconds=300)
    assert recovered is not None
    assert recovered["operation_id"] == op["operation_id"]
    assert recovered["lease_id"] != first["lease_id"]


# ---------------------------------------------------------------------------
# Finish: idempotent result submission, lease fencing, sanitized/bounded output
# ---------------------------------------------------------------------------


def test_finish_release_operation_is_idempotent_for_repeated_submission_with_matching_lease(tmp_path):
    store = _store(tmp_path)
    op = store.create_release_operation("operator", "retail-betty", "check")
    claimed = store.claim_release_operation("retail-betty", granted_capabilities=["release.check"])

    first = store.finish_release_operation(op["operation_id"], "retail-betty", "succeeded", 0, "ok", "", lease_id=claimed["lease_id"])
    second = store.finish_release_operation(op["operation_id"], "retail-betty", "succeeded", 0, "ok", "", lease_id=claimed["lease_id"])

    assert first == second
    assert second["status"] == "succeeded"


def test_finish_release_operation_requires_active_lease_id(tmp_path):
    store = _store(tmp_path)
    op = store.create_release_operation("operator", "retail-betty", "check")
    store.claim_release_operation("retail-betty", granted_capabilities=["release.check"])

    with pytest.raises(StaleReleaseOperationLease):
        store.finish_release_operation(op["operation_id"], "retail-betty", "succeeded", 0, "ok", "")


def test_finish_release_operation_rejects_stale_lease(tmp_path):
    store = _store(tmp_path)
    op = store.create_release_operation("operator", "retail-betty", "check")
    stale = store.claim_release_operation("retail-betty", granted_capabilities=["release.check"], lease_seconds=1)

    expired = (datetime.now(timezone.utc) - timedelta(seconds=5)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    with store._connect() as conn:
        conn.execute("update release_operations set lease_expires_at=? where operation_id=?", (expired, op["operation_id"]))
    fresh = store.claim_release_operation("retail-betty", granted_capabilities=["release.check"], lease_seconds=300)

    with pytest.raises(StaleReleaseOperationLease):
        store.finish_release_operation(op["operation_id"], "retail-betty", "succeeded", 0, "late duplicate", "", lease_id=stale["lease_id"])

    still_running = store.get_release_operation(op["operation_id"])
    assert still_running["status"] == "running"
    assert still_running["lease_id"] == fresh["lease_id"]


def test_finish_release_operation_wrong_node_returns_none(tmp_path):
    store = _store(tmp_path)
    op = store.create_release_operation("operator", "retail-betty", "check")
    store.claim_release_operation("retail-betty", granted_capabilities=["release.check"])
    assert store.finish_release_operation(op["operation_id"], "operator", "succeeded", 0, "ok", "") is None


def test_finish_release_operation_sanitizes_and_bounds_output(tmp_path):
    store = _store(tmp_path)
    op = store.create_release_operation("operator", "retail-betty", "check")
    claimed = store.claim_release_operation("retail-betty", granted_capabilities=["release.check"])
    huge = "x" * 20000

    finished = store.finish_release_operation(op["operation_id"], "retail-betty", "succeeded", 0, huge, "", lease_id=claimed["lease_id"])

    assert len(finished["stdout"]) <= 4200
    assert "truncated" in finished["stdout"]


# ---------------------------------------------------------------------------
# Audit events
# ---------------------------------------------------------------------------


def test_release_operation_events_record_full_lifecycle(tmp_path):
    store = _store(tmp_path)
    op = store.create_release_operation("operator", "retail-betty", "rollback")
    store.approve_release_operation(op["operation_id"], "operator")
    claimed = store.claim_release_operation("retail-betty", granted_capabilities=["release.activate"])
    store.finish_release_operation(op["operation_id"], "retail-betty", "succeeded", 0, "ok", "", lease_id=claimed["lease_id"])

    events = store.list_release_operation_events(op["operation_id"])
    event_types = [event["event_type"] for event in events]
    assert event_types == ["requested", "approved", "claimed", "finished"]
    assert events[0]["actor_node_id"] == "operator"
    assert events[-1]["actor_node_id"] == "retail-betty"


# ---------------------------------------------------------------------------
# HTTP: authorization, ownership, approval gate, request/approve/status/claim/result
# ---------------------------------------------------------------------------


def test_release_operations_request_requires_matching_capability_per_action(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {})
        token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.check"])

        status, data = request("POST", base + "/release/operations", {"target_node_id": "retail-betty", "action": "stage"}, token=token)
        assert status == 403
        assert data["capability"] == "release.stage"
    finally:
        server.shutdown()


def test_release_operations_request_check_queues_directly_when_authorized(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {})
        token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.check"])

        status, data = request("POST", base + "/release/operations", {"target_node_id": "retail-betty", "action": "check"}, token=token)
        assert status == 200
        assert data["status"] == "pending"
    finally:
        server.shutdown()


def test_release_operations_request_activate_is_not_claimable_until_approved(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        worker_token = store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {}, granted_capabilities=["release.activate"])
        operator_token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.activate"])

        status, created = request(
            "POST", base + "/release/operations", {"target_node_id": "retail-betty", "action": "activate", "version": "v2026.07.14-1"}, token=operator_token
        )
        assert status == 200
        assert created["status"] == "awaiting_approval"

        status, claim = request("POST", base + "/release/operations/claim", {}, token=worker_token)
        assert status == 200
        assert claim["operation"] is None

        status, approved = request("POST", base + f"/release/operations/{created['operation_id']}/approve", {}, token=operator_token)
        assert status == 200
        assert approved["status"] == "pending"

        status, claim = request("POST", base + "/release/operations/claim", {}, token=worker_token)
        assert status == 200
        assert claim["operation"]["operation_id"] == created["operation_id"]
    finally:
        server.shutdown()


def test_release_operations_approve_requires_release_activate_capability(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {})
        operator_token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.activate"])
        bystander_token = store.register_node("bystander", "Bystander", "poll://bystander", {}, granted_capabilities=[])

        status, created = request(
            "POST", base + "/release/operations", {"target_node_id": "retail-betty", "action": "rollback"}, token=operator_token
        )
        status, data = request("POST", base + f"/release/operations/{created['operation_id']}/approve", {}, token=bystander_token)
        assert status == 403
        assert data["capability"] == "release.activate"
    finally:
        server.shutdown()


def test_release_operations_status_endpoint_requires_ownership(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {})
        operator_token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.check", "introspection.release"])
        eve_token = store.register_node("eve", "Eve", "poll://eve", {}, granted_capabilities=["introspection.release"])

        status, created = request("POST", base + "/release/operations", {"target_node_id": "retail-betty", "action": "check"}, token=operator_token)

        status, data = request("GET", base + f"/release/operations/{created['operation_id']}", token=eve_token)
        assert status == 403
        assert data["error"] == "forbidden"

        status, data = request("GET", base + f"/release/operations/{created['operation_id']}", token=operator_token)
        assert status == 200
        assert data["operation_id"] == created["operation_id"]
    finally:
        server.shutdown()


def test_release_operations_status_endpoint_requires_introspection_release_capability(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {})
        operator_token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.check"])

        status, created = request("POST", base + "/release/operations", {"target_node_id": "retail-betty", "action": "check"}, token=operator_token)
        status, data = request("GET", base + f"/release/operations/{created['operation_id']}", token=operator_token)
        assert status == 403
        assert data["capability"] == "introspection.release"
    finally:
        server.shutdown()


def test_release_operations_request_unknown_action_returns_400(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {})
        token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.check"])
        status, data = request("POST", base + "/release/operations", {"target_node_id": "retail-betty", "action": "nope"}, token=token)
        assert status == 400
    finally:
        server.shutdown()


def test_release_operations_request_missing_target_returns_400(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.check"])
        status, data = request("POST", base + "/release/operations", {"action": "check"}, token=token)
        assert status == 400
    finally:
        server.shutdown()


def test_release_operations_request_unknown_target_returns_404(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.check"])
        status, data = request("POST", base + "/release/operations", {"target_node_id": "ghost", "action": "check"}, token=token)
        assert status == 404
    finally:
        server.shutdown()


def test_release_operations_request_invalid_activate_version_returns_400(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {})
        token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.activate"])
        status, data = request(
            "POST", base + "/release/operations", {"target_node_id": "retail-betty", "action": "activate", "version": "latest"}, token=token
        )
        assert status == 400
    finally:
        server.shutdown()


def test_release_operations_claim_and_result_roundtrip(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        worker_token = store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {}, granted_capabilities=["release.check"])
        operator_token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.check", "introspection.release"])

        status, created = request("POST", base + "/release/operations", {"target_node_id": "retail-betty", "action": "check"}, token=operator_token)
        status, claim = request("POST", base + "/release/operations/claim", {}, token=worker_token)
        assert status == 200
        assert claim["operation"]["operation_id"] == created["operation_id"]
        lease_id = claim["operation"]["lease_id"]

        status, result = request(
            "POST",
            base + f"/release/operations/{created['operation_id']}/result",
            {"status": "succeeded", "exit_code": 0, "stdout": "current", "stderr": "", "lease_id": lease_id},
            token=worker_token,
        )
        assert status == 200
        assert result["status"] == "succeeded"

        status, fetched = request("GET", base + f"/release/operations/{created['operation_id']}", token=operator_token)
        assert status == 200
        assert fetched["stdout"] == "current"
    finally:
        server.shutdown()


def test_release_operations_result_rejects_stale_lease_with_409(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        worker_token = store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {}, granted_capabilities=["release.check"])
        operator_token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.check"])

        status, created = request("POST", base + "/release/operations", {"target_node_id": "retail-betty", "action": "check"}, token=operator_token)
        request("POST", base + "/release/operations/claim", {}, token=worker_token)

        status, rejected = request(
            "POST",
            base + f"/release/operations/{created['operation_id']}/result",
            {"status": "succeeded", "exit_code": 0, "stdout": "wrong", "stderr": "", "lease_id": "not-the-real-lease"},
            token=worker_token,
        )
        assert status == 409
    finally:
        server.shutdown()


def test_release_operations_claim_requires_release_check_capability(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        token = store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {}, granted_capabilities=[])
        status, data = request("POST", base + "/release/operations/claim", {}, token=token)
        assert status == 403
    finally:
        server.shutdown()


def test_release_operations_result_requires_a_release_capability(tmp_path):
    server, base, store = start_hub(tmp_path)
    try:
        worker_token = store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {}, granted_capabilities=["release.check"])
        operator_token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.check"])
        status, created = request("POST", base + "/release/operations", {"target_node_id": "retail-betty", "action": "check"}, token=operator_token)
        request("POST", base + "/release/operations/claim", {}, token=worker_token)

        store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {}, node_token=worker_token, granted_capabilities=[])
        status, data = request(
            "POST",
            base + f"/release/operations/{created['operation_id']}/result",
            {"status": "succeeded", "exit_code": 0, "stdout": "ok", "stderr": ""},
            token=worker_token,
        )
        assert status == 403
    finally:
        server.shutdown()


# ---------------------------------------------------------------------------
# Worker execution end to end (fixed argv allowlist, prefix confinement)
# ---------------------------------------------------------------------------


def _write_ok_update_script(prefix, tmp_path):
    prefix.mkdir()
    script = prefix / "update.sh"
    script.write_text("#!/usr/bin/env python3\nimport sys\nsys.stdout.write('{\"ok\": true}')\nsys.exit(0)\n")
    script.chmod(0o755)
    return script


def test_release_worker_once_claims_executes_and_submits_result(tmp_path):
    prefix = tmp_path / "ellie-retail"
    script = _write_ok_update_script(prefix, tmp_path)

    server, base, store = start_hub(tmp_path)
    try:
        worker_token = store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {}, granted_capabilities=["release.check"])
        operator_token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.check", "introspection.release"])

        status, created = request("POST", base + "/release/operations", {"target_node_id": "retail-betty", "action": "check"}, token=operator_token)
        assert status == 200

        did_work = release_worker_once(base, worker_token, str(script), str(prefix), timeout_seconds=5)
        assert did_work is True

        status, fetched = request("GET", base + f"/release/operations/{created['operation_id']}", token=operator_token)
        assert status == 200
        assert fetched["status"] == "succeeded"
        assert fetched["exit_code"] == 0
    finally:
        server.shutdown()


def test_release_worker_once_returns_false_when_nothing_claimable(tmp_path):
    prefix = tmp_path / "ellie-retail"
    script = _write_ok_update_script(prefix, tmp_path)
    server, base, store = start_hub(tmp_path)
    try:
        worker_token = store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {}, granted_capabilities=["release.check"])
        did_work = release_worker_once(base, worker_token, str(script), str(prefix), timeout_seconds=5)
        assert did_work is False
    finally:
        server.shutdown()


def test_release_worker_once_marks_failed_when_update_script_outside_configured_prefix(tmp_path):
    real_prefix = tmp_path / "ellie-retail"
    script = _write_ok_update_script(real_prefix, tmp_path)
    wrong_prefix = tmp_path / "wrong-prefix"
    wrong_prefix.mkdir()

    server, base, store = start_hub(tmp_path)
    try:
        worker_token = store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {}, granted_capabilities=["release.check"])
        operator_token = store.register_node("operator", "Operator", "poll://operator", {}, granted_capabilities=["release.check", "introspection.release"])

        status, created = request("POST", base + "/release/operations", {"target_node_id": "retail-betty", "action": "check"}, token=operator_token)

        did_work = release_worker_once(base, worker_token, str(script), str(wrong_prefix), timeout_seconds=5)
        assert did_work is True

        status, fetched = request("GET", base + f"/release/operations/{created['operation_id']}", token=operator_token)
        assert fetched["status"] == "failed"
    finally:
        server.shutdown()


def test_release_worker_once_activate_end_to_end_with_approval(tmp_path):
    prefix = tmp_path / "ellie-retail"
    prefix.mkdir()
    marker = tmp_path / "argv.txt"
    script = prefix / "update.sh"
    script.write_text(f"#!/usr/bin/env bash\nprintf '%s\\n' \"$@\" > {str(marker)!r}\nprintf '{{\"ok\": true}}'\nexit 0\n")
    script.chmod(0o755)

    server, base, store = start_hub(tmp_path)
    try:
        worker_token = store.register_node("retail-betty", "Retail Betty", "poll://retail-betty", {}, granted_capabilities=["release.activate"])
        operator_token = store.register_node(
            "operator", "Operator", "poll://operator", {}, granted_capabilities=["release.activate", "introspection.release"]
        )

        status, created = request(
            "POST", base + "/release/operations", {"target_node_id": "retail-betty", "action": "activate", "version": "v2026.07.14-1"}, token=operator_token
        )
        request("POST", base + f"/release/operations/{created['operation_id']}/approve", {}, token=operator_token)

        did_work = release_worker_once(base, worker_token, str(script), str(prefix), timeout_seconds=5)
        assert did_work is True

        assert marker.read_text().splitlines() == ["--activate-staged", "v2026.07.14-1", "--yes", "--json"]
        status, fetched = request("GET", base + f"/release/operations/{created['operation_id']}", token=operator_token)
        assert fetched["status"] == "succeeded"
    finally:
        server.shutdown()
