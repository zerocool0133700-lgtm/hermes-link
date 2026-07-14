# Hermes Link Protocol v1

This document defines the wire contract between Hermes Link nodes (the Link
receiver in `server.py`, the hub in `hub.py`, and the CLI client in `cli.py`) and
the on-disk schema versioning that lets those components upgrade without
corrupting state.

The current protocol version is **1** (`hermes_link.protocol.PROTOCOL_VERSION`).

## Protocol version on the wire

### Responses

Every JSON response carries a top-level `protocol_version` integer field:

```json
{ "ok": true, "service": "hermes-link", "protocol_version": 1 }
```

The field is injected in one place — `hermes_link/protocol.py`'s `json_bytes()`,
which backs `json_response()` — so every response emitted by both `server.py` and
`hub.py` includes it automatically. Handlers never set it themselves.

### Requests

A client MAY send the optional header:

```
X-Hermes-Link-Protocol-Version: 1
```

(`hermes_link.protocol.PROTOCOL_VERSION_HEADER`). The CLI (`_json_request`,
`_signed_request`) and the hub client (`hub_json_request`) send it set to
`PROTOCOL_VERSION` on every request. The header is not part of the HMAC signature
payload, so adding it does not affect signed-request verification.

Server-side handling (`negotiate_protocol_version`, called once at the top of
each handler's `do_GET`/`do_POST`):

- **Header absent** → proceed normally. This keeps every pre-v1 caller working
  unchanged.
- **Header ≤ server `PROTOCOL_VERSION`** → proceed normally.
- **Header > server `PROTOCOL_VERSION`** (a newer client talking to an older
  server) → respond `409 Conflict` with a clear body and do not process the
  request:

  ```json
  {
    "error": "incompatible protocol version",
    "server_protocol_version": 1,
    "client_protocol_version": 2,
    "protocol_version": 1
  }
  ```

- **Header present but not an integer** → treated as absent (proceed), so a
  malformed header never hard-fails an otherwise valid request.

This is the "mixed-version nodes fail with a clear compatibility error rather
than corrupting state" guarantee: an older server rejects a newer client loudly
instead of silently misinterpreting a request it does not understand.

## Schema versioning and migrations

Both SQLite stores (`LinkStore` in `store.py`, `HubStore` in `hub.py`) manage
their schema through the generic framework in `hermes_link/migrations.py` instead
of ad hoc `create table if not exists` / `try: alter ... except` code.

### The ledger

Each database has a ledger table, created on first use:

```sql
create table if not exists schema_migrations(
  version integer primary key,
  applied_at text not null
);
```

The current schema version is `max(version)` in that table (0 if empty/absent).

### Migrations

A `Migration` has an integer `version`, a `description`, and either a `sql`
script or a `fn(conn)` callable (or both, applied in that order). `apply_migrations(conn, migrations)`:

- Sorts migrations by `version` and rejects duplicate versions.
- Applies only migrations with `version` greater than the current ledger
  version, in ascending order.
- Runs **each migration in its own transaction** (explicit `BEGIN`/`COMMIT`,
  with `ROLLBACK` on failure). If a migration fails partway, none of its DDL/DML
  survives and no ledger row is written for it; migrations that already succeeded
  earlier in the same run stay applied.
- Is **idempotent**: re-running when nothing new applies is a no-op and does not
  duplicate ledger rows or error.
- Raises `IncompatibleSchemaVersionError` if the ledger reports a version
  **higher** than the highest migration the running code knows about — i.e. an
  old binary opening a database written by a newer build. It refuses rather than
  silently proceeding.

Because migrations execute inside an explicit transaction, `sql` scripts are run
statement-by-statement (split on `;`) rather than via `executescript` (which
would implicitly commit and defeat rollback). Keep `sql` free of semicolons
inside string literals; use `fn` for anything more elaborate.

### Current migration sets

Link node store (`store.py`):

| Version | Description |
| ------- | ----------- |
| 1 | Initial Link node schema (nodes, pairings, pairing_tokens, tasks, nonces, audit, files). |

Hub store (`hub.py`):

| Version | Description |
| ------- | ----------- |
| 1 | Initial hub schema (nodes without `shared_secret`, aliases, enrollment_tokens, hub_tasks). |
| 2 | Add `nodes.shared_secret` (idempotent: skips the column if a pre-framework database already grew it via the old ad hoc `alter`). |

A "v0" hub database — base tables, no `shared_secret`, no ledger, from before this
change — migrates cleanly forward: migration 1's `create table if not exists`
statements are no-ops against the existing tables, and migration 2 adds the
missing column. Databases that already ran the old ad hoc alter are also handled,
because migration 2 checks `pragma table_info(nodes)` before altering.

## Bumping the protocol version in the future

When a future change breaks backward compatibility on the wire:

1. Increment `PROTOCOL_VERSION` in `hermes_link/protocol.py`. Every response's
   `protocol_version` field and every client's request header update
   automatically.
2. Keep the server tolerant of older clients where feasible (a client sending a
   lower version, or no header, should still be served if the older shape is
   still supported). The built-in check only rejects clients declaring a version
   *newer* than the server.
3. If the change also touches the database, append a new `Migration` (never edit
   a released one) to the relevant store's migration list with the next
   `version` number. Old databases upgrade on the next `init_schema()`; newer
   databases opened by an older binary raise `IncompatibleSchemaVersionError`.
4. Document the new version in a `protocol-v2.md` and note the delta from v1.
