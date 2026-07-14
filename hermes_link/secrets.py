"""POSIX-only permission hardening and token-hashing helpers.

These helpers tighten filesystem permissions on Hermes Link's on-disk state
(the link_home directory, the SQLite stores, and the hub.json credential
file) and provide a small, consistent way to hash short-TTL bootstrap
tokens before they touch disk.

Permission enforcement is POSIX-only: on non-POSIX platforms (checked via
``os.name``) the directory/file creation still happens, but the chmod calls
are skipped rather than raising. This keeps the helpers safe to call
unconditionally from the rest of the codebase.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

_PRIVATE_DIR_MODE = 0o700
_PRIVATE_FILE_MODE = 0o600


def _is_posix() -> bool:
    return os.name == "posix"


def ensure_private_dir(path: str | Path) -> Path:
    """Create `path` (and parents) and ensure it is mode 0700 on POSIX.

    Tightens the mode even if the directory already existed with looser
    permissions -- `Path.mkdir(exist_ok=True)` alone will not do that.
    No-ops the permission change (but still creates the directory) on
    non-POSIX platforms.
    """
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    if _is_posix():
        os.chmod(path, _PRIVATE_DIR_MODE)
    return path


def secure_file_mode(path: str | Path) -> Path:
    """Set `path`'s mode to 0600 on POSIX; no-op on non-POSIX platforms.

    Intended to be called right after a file is created (e.g. via
    `Path.write_text`/`write_bytes` or `sqlite3.connect`), since umask alone
    won't reliably produce 0600.
    """
    path = Path(path)
    if _is_posix():
        os.chmod(path, _PRIVATE_FILE_MODE)
    return path


def hash_token(token: str) -> str:
    """Hash a bootstrap token for at-rest storage (SHA-256 hex digest)."""
    return hashlib.sha256(token.encode()).hexdigest()
