"""A small, generic SQLite migration framework.

Migrations are ordered by integer ``version``. Each is applied at most once,
inside its own transaction, and recorded in a ``schema_migrations`` ledger. The
framework is idempotent: re-running it when nothing new applies is a no-op.

A migration carries either a ``sql`` script (semicolon-separated statements) or a
``fn`` callable that receives the open connection -- or both, applied in that
order. Because migrations run inside an explicit transaction, ``sql`` scripts are
executed statement-by-statement (splitting on ``;``) rather than via
``executescript`` (which would implicitly commit and defeat rollback). Keep
``sql`` free of semicolons inside string literals; use ``fn`` for anything more
elaborate.
"""

from __future__ import annotations

from dataclasses import dataclass
import sqlite3
from typing import Callable

from .models import utc_now

_LEDGER_DDL = """
create table if not exists schema_migrations(
  version integer primary key,
  applied_at text not null
)
"""


class IncompatibleSchemaVersionError(RuntimeError):
    """Raised when the ledger reports a version newer than this code understands.

    This means an older binary is opening a database written by a newer one; we
    refuse to proceed rather than silently corrupt state.
    """


@dataclass(frozen=True)
class Migration:
    version: int
    description: str
    sql: str | None = None
    fn: Callable[[sqlite3.Connection], None] | None = None

    def apply(self, conn: sqlite3.Connection) -> None:
        if self.sql is not None:
            for statement in _split_statements(self.sql):
                conn.execute(statement)
        if self.fn is not None:
            self.fn(conn)


def _split_statements(sql: str) -> list[str]:
    return [stmt.strip() for stmt in sql.split(";") if stmt.strip()]


def _ledger_exists(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "select 1 from sqlite_master where type='table' and name='schema_migrations'"
    ).fetchone()
    return row is not None


def current_schema_version(conn: sqlite3.Connection) -> int:
    """Return the highest applied migration version, or 0 if none/absent."""
    if not _ledger_exists(conn):
        return 0
    row = conn.execute("select max(version) from schema_migrations").fetchone()
    value = row[0] if row is not None else None
    return int(value) if value is not None else 0


def apply_migrations(conn: sqlite3.Connection, migrations: list[Migration]) -> int:
    """Apply every migration newer than the current version, in order.

    Each pending migration runs in its own transaction; on failure it is rolled
    back with no ledger row written, while earlier migrations in the run stay
    applied. Returns the resulting schema version.
    """
    ordered = sorted(migrations, key=lambda m: m.version)
    seen: set[int] = set()
    for migration in ordered:
        if migration.version in seen:
            raise ValueError(f"duplicate migration version: {migration.version}")
        seen.add(migration.version)

    previous_isolation = conn.isolation_level
    # Take manual control of transactions so DDL is rolled back cleanly on error.
    conn.isolation_level = None
    try:
        conn.execute(_LEDGER_DDL)
        current = current_schema_version(conn)
        known_max = ordered[-1].version if ordered else 0
        if current > known_max:
            raise IncompatibleSchemaVersionError(
                f"database schema version {current} is newer than this build "
                f"understands (max known migration is {known_max}); upgrade required"
            )
        for migration in ordered:
            if migration.version <= current:
                continue
            conn.execute("begin")
            try:
                migration.apply(conn)
                conn.execute(
                    "insert into schema_migrations(version, applied_at) values (?, ?)",
                    (migration.version, utc_now()),
                )
                conn.execute("commit")
            except Exception:
                conn.execute("rollback")
                raise
            current = migration.version
        return current
    finally:
        conn.isolation_level = previous_isolation
