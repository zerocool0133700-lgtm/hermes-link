# Hermes Link Node Roles and Capabilities

Status: Phase 0 contract for the production-readiness plan. This document defines the
capability vocabulary, the policy bundles, the role-to-bundle mapping, the per-endpoint
capability + owner-rule categorization, and the retention categories. The security
reasoning behind these choices lives in `docs/production-threat-model.md`.

The capability model here is **default-deny**: a capability a node does not explicitly hold
is denied. Task 5 of the plan implements request-time enforcement; until then this document
is the specification the enforcement code must match. Where the operator has not decided a
value, it is marked **TBD — pending operator decision**.

---

## 1. Capability vocabulary

These are the initial capabilities. Names are stable; later tasks must use these exact
strings rather than invent new ones.

| Capability | Meaning |
|---|---|
| `node.read` | Read node identity/health/inventory (self, mesh, hub node list). |
| `profiles.read` | List available profiles. |
| `tasks.dispatch` | Create/dispatch a task to a node. |
| `tasks.read-own` | Read the status/result of a task the caller created (owner-scoped). |
| `tasks.cancel-own` | Cancel a task the caller created (owner-scoped). |
| `introspection.plugins` | List installed plugins on a node. |
| `introspection.sessions` | List agent sessions on a node. |
| `introspection.release` | Read release/update status on a node. |
| `files.send` | Upload a file to a node's staging area. |
| `files.read-own` | Read/list files the caller uploaded (owner-scoped). |
| `remediation.restart-service` | Perform an approved service restart / remediation action. |
| `release.check` | Check release/version status. |
| `release.stage` | Stage a release for later activation. |
| `release.activate` | Activate a staged release. |
| `development.dispatch` | Dispatch development tasks (coding/test/review) to a dev worker. |
| `monitoring.read` | Read a node's structured monitoring observation (host facts, systemd states, bounded HTTP probes, retail release/manifest status). |

---

## 2. Policy bundles

Bundles are named groupings of capabilities assigned to roles.

| Bundle | Capabilities | Intent |
|---|---|---|
| `retail-observer` | `node.read`, `profiles.read`, `tasks.read-own`, `introspection.plugins`, `introspection.sessions`, `introspection.release`, `release.check`, `monitoring.read` | Health, release status, structured monitoring, and bounded logs. **No** arbitrary task dispatch, remediation, or release changes. |
| `retail-operator` | `retail-observer` + `remediation.restart-service` | Observer plus approved service restart / remediation. |
| `release-operator` | `retail-operator` + `release.stage`, `release.activate` | Operator plus staged release actions. |
| `development-worker` | `node.read`, `profiles.read`, `tasks.dispatch`, `tasks.read-own`, `tasks.cancel-own`, `development.dispatch`, `files.send`, `files.read-own`, `introspection.plugins`, `introspection.sessions` | Scoped coding/test/review work against **explicitly allowlisted** workdirs, profiles, and toolsets only. |

---

## 3. Roles and default bundle mapping

| Role | Initial nodes | Connectivity | Default bundle | Authority |
|---|---|---|---|---|
| Control/operator | Ellie Home on the current AMD workstation | Outbound/inbound to hub | `release-operator` (operator plane) | Inventory, monitoring, approved remediation, release coordination |
| Hub | Dedicated management VPS or hardened control-plane service | TLS-only public endpoint | n/a (enrollment/queue/inventory authority) | Enrollment, queueing, node/profile inventory, audit routing |
| Retail worker | `retail-betty` VPS | Outbound polling only | `retail-observer` | Read-only monitoring profile initially |
| Retail worker | `retail-georgia` VPS | Outbound polling only | `retail-observer` | Read-only monitoring profile initially |
| Internal development workers | DevServer and future LAN boxes | Hub or direct LAN | `development-worker` | Scoped coding/test/review profiles |

Notes:

- **Retail default is monitoring-only.** `retail-betty` and `retail-georgia` start on
  `retail-observer`. Promotion to `retail-operator` (to allow service restart) or
  `release-operator` requires an explicit operator grant.
- **Pairing/enrollment grants none of these by default.** A freshly enrolled node holds no
  capabilities until a bundle is assigned (default-deny).
- Assign direct-peer bundles locally with `hermes-link grant <node-id> --role <bundle>`.
  Assign enrolled hub-node bundles on the hub host with
  `hermes-link hub grant <node-id> --role <bundle>`.
- Retail node IDs and aliases beyond the two named here: **TBD — pending operator
  decision.**

---

## 4. Endpoint categorization

Every HTTP endpoint in `hermes_link/server.py` (direct mode) and `hermes_link/hub.py`
(hub mode) is categorized into exactly one action class — **monitoring-only**,
**remediation**, **release**, **file**, **session**, or **development** — and mapped to a
required capability and an owner/tenant rule.

Categories in use: monitoring-only, remediation, release, file, session, development.
(No endpoint currently implements a remediation or release action; those categories are
reserved here for the capabilities that Task 5 and later remediation/release work will
attach. They are listed so the contract is complete.)

### 4.1 Direct mode — `hermes_link/server.py`

| Method + path | Category | Required capability | Owner / tenant rule |
|---|---|---|---|
| `GET /health` | monitoring-only | none (public) | Public, unauthenticated liveness only. |
| `GET /nodes/self` | monitoring-only | none (public) | Public node identity; no plugin inventory exposed. |
| `GET /profiles` | monitoring-only | `profiles.read` | Any signed paired peer with the capability. |
| `GET /introspect/node` | monitoring-only | `node.read` | Any signed paired peer with the capability. |
| `GET /mesh/nodes` | monitoring-only | `node.read` | Any signed paired peer with the capability. |
| `GET /introspect/plugins` | session | `introspection.plugins` | Any signed paired peer with the capability. |
| `GET /sessions` | session | `introspection.sessions` | Any signed paired peer with the capability. |
| `GET /introspect/update` | release | `introspection.release` | Any signed paired peer with the capability. |
| `GET /monitoring` | monitoring-only | `monitoring.read` | Any signed paired peer with the capability. Returns a live-collected structured observation; disabled unless `capabilities.monitoring.enabled` is set. |
| `GET /tasks/{id}` | development | `tasks.read-own` | **Owner-scoped** — caller must be the peer who created the task (closes gap R1, Task 3). |
| `GET /tasks/{id}/result` | development | `tasks.read-own` | **Owner-scoped** — same as above. |
| `GET /files` | file | `files.read-own` | **Owner-scoped** — caller sees only files it uploaded (closes gap R1, Task 3). |
| `GET /files/{id}` | file | `files.read-own` | **Owner-scoped** — same as above. |
| `POST /pair/start` | monitoring-only (bootstrap) | none (gated by `pairing_enabled` + one-time token) | Disabled by default; issues a one-time, expiring pairing token. |
| `POST /pair/complete` | monitoring-only (bootstrap) | none (gated by one-time token + optional allowlist) | Establishes identity only; grants no capabilities. |
| `POST /tasks` | development | `tasks.dispatch` (dev workers: `development.dispatch`) | Creator becomes the task owner; dev dispatch limited to allowlisted workdirs/profiles/toolsets. |
| `POST /sessions/chat` | session | `introspection.sessions` + `tasks.dispatch` | Resumes/creates a session-backed task; creator is owner. |
| `POST /files` | file | `files.send` | Uploader becomes the file owner; size bounded by `files.max_bytes`. |

### 4.2 Hub mode — `hermes_link/hub.py`

| Method + path | Category | Required capability | Owner / tenant rule |
|---|---|---|---|
| `GET /health` | monitoring-only | none (public) | Public liveness only. |
| `GET /nodes` | monitoring-only | `node.read` | Bearer-authenticated node; inventory read. |
| `GET /profiles` | monitoring-only | `profiles.read` | Bearer-authenticated node. |
| `GET /nodes/{node_id}/monitoring` | monitoring-only | `monitoring.read` | Bearer-authenticated node. Returns the node's latest persisted observation (from heartbeat) plus derived `online`/`degraded`/`offline`/`incompatible` status. |
| `GET /tasks/{id}` | development | `tasks.read-own` | **Owner-scoped** — caller must be the task's `from_node_id` or `to_node_id`. |
| `GET /chat/{id}` | session | `tasks.read-own` | **Owner-scoped** — same from/to check. |
| `POST /enroll` | monitoring-only (bootstrap) | none (gated by one-time enrollment token) | Establishes identity + issues `node_token`; grants no capabilities by itself. |
| `POST /heartbeat` | monitoring-only | `node.read` | Bearer or signed node; liveness update. An optional `observation` object in the body is persisted as that node's latest monitoring observation. |
| `POST /tasks` | development | `tasks.dispatch` | Caller becomes `from_node_id` (owner). |
| `POST /chat` | development | `development.dispatch` | Caller becomes `from_node_id` (owner). |
| `POST /tasks/claim` (and aliases `/claim`, `/worker`, `/worker/next`) | development | `development.dispatch` (worker poll) | Worker claims only tasks addressed to its own `node_id`. |
| `POST /tasks/{id}/cancel` | development | `tasks.cancel-own` | **Owner-scoped** — only the task's `from_node_id` may cancel. |
| `POST /chat/{id}/cancel` | session | `tasks.cancel-own` | **Owner-scoped** — same rule. |
| `POST /tasks/{id}/result` | development | `development.dispatch` (result submit) | Only the assigned `to_node_id` worker may submit a result. |
| `GET /release/operations/{id}` | release | `introspection.release` | **Owner-scoped** — caller must be the operation's `requester_node_id` or `target_node_id`. |
| `POST /release/operations` | release | `release.check` / `release.stage` / `release.activate`, keyed by `action` | Caller becomes `requester_node_id` (owner). `activate`/`rollback` require `release.activate` and start `awaiting_approval` — not claimable until a separate `/approve` call. |
| `POST /release/operations/claim` | release | `release.check`, `release.stage`, or `release.activate` (worker poll) | Worker claims only approved, pending operations targeted at its own `node_id`, further filtered to actions its own granted capabilities authorize. |
| `POST /release/operations/{id}/approve` | release | `release.activate` | The required second, explicit approval step for `activate`/`rollback` before an operation becomes claimable. |
| `POST /release/operations/{id}/result` | release | `release.check` / `release.stage` / `release.activate` (result submit) | Only the assigned `target_node_id` worker may submit a result; lease-fenced and idempotent, output bounded and sanitized. |

The signed hub fallback records nonces persistently and rejects replayed requests.

---

## 5. Retention categories

Retention *categories* are firm. Retention *periods* the operator has not yet set are
marked **TBD — pending operator decision.**

| Category | Data | Retention period |
|---|---|---|
| Prompts / results | task prompts, stdout/stderr, exit codes, returned artifacts | **TBD — pending operator decision** |
| Audit events | `audit` trail (actor, target, capability, correlation ID, timestamps, bounded result) | **TBD — pending operator decision** (integrity-critical; expected to be the longest-lived) |
| Nonces | per-peer / per-node replay-defense nonces | **TBD — pending operator decision** (only needs to outlive the timestamp-skew window) |
| Staged files | uploads in `files/incoming` and their `FileRecord` rows | **TBD — pending operator decision** |

Default data rule (firm): retail task prompts and results **must not contain end-user /
customer data**; moving end-user data through Hermes Link on retail nodes requires a
separate explicit operator decision.
