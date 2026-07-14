"""Retention/maintenance sweep for a Link node's on-disk state.

Ties together the per-category prune APIs on `LinkStore` (and, if this node
also runs a hub, `HubStore`) into one report: how many rows/files are
eligible for cleanup in each category, either as a dry-run count or as an
actual delete. Never touches active/pending/running tasks, active unexpired
tokens, pairings/nodes, or files still referenced by a `files` row -- each
prune method underneath enforces that on its own.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import LinkPaths, load_config
from .hub import HubStore
from .store import LinkStore


@dataclass(frozen=True, slots=True)
class RetentionConfig:
    nonce_retention_days: int = 1
    token_retention_days: int = 7
    task_retention_days: int = 30
    audit_retention_days: int = 90
    file_retention_days: int = 30
    orphan_file_min_age_hours: int = 24


def _hub_db_path(paths: LinkPaths) -> Path:
    return paths.link_home / "hub.db"


def _staging_dirs(paths: LinkPaths) -> list[Path]:
    try:
        config = load_config(paths)
    except FileNotFoundError:
        return []
    staging_rel = ((config.capabilities or {}).get("files") or {}).get("staging_dir", "files/incoming")
    return [paths.link_home / str(staging_rel)]


def run_retention(paths: LinkPaths, config: RetentionConfig, *, dry_run: bool = True) -> dict[str, Any]:
    store = LinkStore(paths.db_path)
    store.init_schema()

    categories: dict[str, int] = {
        "direct_nonces": store.prune_nonces(config.nonce_retention_days, dry_run=dry_run),
        "pairing_tokens": store.prune_pairing_tokens(config.token_retention_days, dry_run=dry_run),
        "tasks": store.prune_tasks(config.task_retention_days, dry_run=dry_run),
        "audit": store.prune_audit(config.audit_retention_days, dry_run=dry_run),
        "file_records": store.prune_file_records(config.file_retention_days, dry_run=dry_run),
        "orphaned_staged_files": store.prune_orphaned_staged_files(
            _staging_dirs(paths), min_age_seconds=config.orphan_file_min_age_hours * 3600, dry_run=dry_run
        ),
    }

    hub_db_path = _hub_db_path(paths)
    hub_present = hub_db_path.exists()
    if hub_present:
        hub_store = HubStore(hub_db_path)
        hub_store.init_schema()
        categories["hub_nonces"] = hub_store.prune_nonces(config.nonce_retention_days, dry_run=dry_run)
        categories["enrollment_tokens"] = hub_store.prune_enrollment_tokens(config.token_retention_days, dry_run=dry_run)
        categories["hub_tasks"] = hub_store.prune_hub_tasks(config.task_retention_days, dry_run=dry_run)
    else:
        categories["hub_nonces"] = 0
        categories["enrollment_tokens"] = 0
        categories["hub_tasks"] = 0

    return {"dry_run": dry_run, "hub_present": hub_present, "categories": categories}
