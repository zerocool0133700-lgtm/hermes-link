from __future__ import annotations

import hashlib
import os
import stat
import sqlite3

import pytest

from hermes_link.config import LinkConfig, resolve_paths, save_config
from hermes_link.hub import HubStore
from hermes_link.store import LinkStore
from hermes_link import secrets as link_secrets
from hermes_link import cli


def _posix_only():
    if os.name != "posix":
        pytest.skip("POSIX-only permission semantics")


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def test_link_home_and_config_json_are_private_on_posix(tmp_path):
    _posix_only()
    paths = resolve_paths(home=tmp_path / "link-home")
    config = LinkConfig(node_id="node-a", display_name="Node A")
    save_config(paths, config)

    assert _mode(paths.link_home) == 0o700
    assert _mode(paths.config_path) == 0o600


def test_link_home_permissions_are_tightened_even_if_dir_preexists_loose(tmp_path):
    _posix_only()
    home = tmp_path / "link-home"
    home.mkdir()
    os.chmod(home, 0o755)
    paths = resolve_paths(home=home)
    config = LinkConfig(node_id="node-a", display_name="Node A")
    save_config(paths, config)

    assert _mode(paths.link_home) == 0o700


def test_link_db_is_private_on_posix(tmp_path):
    _posix_only()
    store = LinkStore(tmp_path / "sub" / "link.db")
    store.init_schema()

    assert _mode(store.db_path) == 0o600
    assert _mode(store.db_path.parent) == 0o700


def test_hub_db_is_private_on_posix(tmp_path):
    _posix_only()
    store = HubStore(tmp_path / "sub" / "hub.db")
    store.init_schema()

    assert _mode(store.db_path) == 0o600
    assert _mode(store.db_path.parent) == 0o700


def test_hub_json_is_private_on_posix(tmp_path):
    _posix_only()
    paths = resolve_paths(home=tmp_path / "link-home")
    cli._save_hub_config(paths, {"hub_url": "http://127.0.0.1:8770", "node_token": "tok", "node_id": "node-a"})

    hub_json_path = cli._hub_config_path(paths)
    assert hub_json_path.exists()
    assert _mode(hub_json_path) == 0o600


def test_pairing_token_is_stored_as_sha256_hash_not_plaintext(tmp_path):
    store = LinkStore(tmp_path / "link.db")
    store.init_schema()

    result = store.create_pairing_token("plaintext-pairing-token", ttl_seconds=300)
    assert result["token"] == "plaintext-pairing-token"

    conn = sqlite3.connect(tmp_path / "link.db")
    row = conn.execute("select token from pairing_tokens").fetchone()
    conn.close()

    assert row is not None
    assert row[0] != "plaintext-pairing-token"
    assert row[0] == hashlib.sha256(b"plaintext-pairing-token").hexdigest()


def test_enrollment_token_is_stored_as_sha256_hash_not_plaintext(tmp_path):
    store = HubStore(tmp_path / "hub.db")
    store.init_schema()

    result = store.create_enrollment_token("node-a", ttl_seconds=300)
    plaintext = result["token"]

    conn = sqlite3.connect(tmp_path / "hub.db")
    row = conn.execute("select token from enrollment_tokens").fetchone()
    conn.close()

    assert row is not None
    assert row[0] != plaintext
    assert row[0] == hashlib.sha256(plaintext.encode()).hexdigest()


def test_hash_token_is_sha256_hex_digest():
    assert link_secrets.hash_token("abc") == hashlib.sha256(b"abc").hexdigest()


def test_permission_helpers_do_not_raise_on_non_posix(tmp_path, monkeypatch):
    # Patch the module's own POSIX guard rather than the real os.name: flipping
    # os.name globally would also change pathlib's WindowsPath/PosixPath
    # dispatch and break filesystem operations unrelated to chmod semantics.
    monkeypatch.setattr(link_secrets, "_is_posix", lambda: False)
    target_dir = tmp_path / "some-dir"
    link_secrets.ensure_private_dir(target_dir)
    assert target_dir.is_dir()

    target_file = tmp_path / "some-file"
    target_file.write_text("x")
    link_secrets.secure_file_mode(target_file)
    assert target_file.read_text() == "x"
