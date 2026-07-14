from pathlib import Path


def test_required_docs_exist_and_cover_security():
    root = Path(__file__).resolve().parents[1]
    two_box = root / "docs" / "two-box-lan-test.md"
    security = root / "docs" / "security-checklist.md"
    assert two_box.exists()
    assert security.exists()
    assert "box A" in two_box.read_text() or "Box A" in two_box.read_text()
    text = security.read_text().lower()
    for phrase in ["pairing required", "signed requests", "nonce replay", "timestamp skew", "no shell"]:
        assert phrase in text


def test_threat_model_doc_exists_and_covers_boundaries_and_gaps():
    root = Path(__file__).resolve().parents[1]
    threat = root / "docs" / "production-threat-model.md"
    assert threat.exists()
    text = threat.read_text()
    lower = text.lower()
    # Actors / roles must be named.
    for actor in ["control/operator", "hub", "retail worker", "development worker"]:
        assert actor.lower() in lower
    # Assets must be enumerated.
    for asset in ["prompts", "results", "credentials", "staged files", "audit"]:
        assert asset in lower
    # The three concrete gaps this plan closes must be described.
    for gap in ["cross-peer", "hub", "replay", "capabilit"]:
        assert gap in lower
    # All 8 security principles must be present (numbered list).
    for n in range(1, 9):
        assert f"{n}." in text
    # Open operator decisions must be explicitly marked TBD.
    assert "TBD" in text
    assert "pending operator decision" in lower


def test_node_roles_doc_exists_and_maps_capabilities_and_endpoints():
    root = Path(__file__).resolve().parents[1]
    roles = root / "docs" / "node-roles-and-capabilities.md"
    assert roles.exists()
    text = roles.read_text()
    lower = text.lower()
    # Every capability in the vocabulary must appear.
    capabilities = [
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
    ]
    for cap in capabilities:
        assert cap in text, cap
    # Every policy bundle must appear.
    for bundle in ["retail-observer", "retail-operator", "release-operator", "development-worker"]:
        assert bundle in text, bundle
    # Role names from the deployment table.
    for role in ["retail-betty", "retail-georgia", "ellie home"]:
        assert role in lower, role
    # Endpoint categories must be present.
    for category in ["monitoring-only", "remediation", "release", "file", "session", "development"]:
        assert category in lower, category
    # Real endpoints must be categorized (spot-check a few from server.py and hub.py).
    for endpoint in ["/tasks", "/files", "/profiles", "/enroll", "/tasks/claim"]:
        assert endpoint in text, endpoint
    # Retention categories with TBD periods.
    assert "retention" in lower
    assert "TBD" in text


def test_node_roles_doc_documents_monitoring():
    root = Path(__file__).resolve().parents[1]
    roles = root / "docs" / "node-roles-and-capabilities.md"
    text = roles.read_text()
    assert "monitoring.read" in text
    assert "/monitoring" in text
    assert "/nodes/{node_id}/monitoring" in text
