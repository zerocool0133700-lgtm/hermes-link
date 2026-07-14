# Hermes Link Production Threat Model

Status: Phase 0 baseline for the production-readiness plan. This document establishes
the trust boundaries, actors, assets, and known risks **before** any protocol code
changes land. Later phases of the plan (Tasks 3, 4, 5) close the concrete gaps named
here. Where the operator has not yet made a decision, the item is marked
**TBD — pending operator decision** with the options under consideration; do not treat
those as settled.

This model covers Hermes Link's two transports:

- **Direct mode** (`hermes_link/server.py`): two nodes pair and exchange a shared HMAC
  secret. Authenticated requests are signed
  (method + path + timestamp + nonce + body-hash, HMAC-SHA256) and carry the
  `X-Hermes-Link-Node/-Timestamp/-Nonce/-Signature` headers. Per-peer nonces are
  recorded to reject replay.
- **Hub mode** (`hermes_link/hub.py`): nodes enroll with a central hub using a one-time
  enrollment token and receive a bearer `node_token` used for outbound polling. A legacy
  HMAC-signed fallback path also exists for nodes with a registered `shared_secret`.

---

## 1. Deployment model and production roles

| Role | Initial nodes | Connectivity | Authority |
|---|---|---|---|
| Control/operator | Ellie Home on the current AMD workstation | Outbound/inbound to hub | Inventory, monitoring, approved remediation, release coordination |
| Hub | Dedicated management VPS or hardened control-plane service | TLS-only public endpoint | Enrollment, queueing, node/profile inventory, audit routing |
| Retail worker | `retail-betty` VPS | Outbound polling only | Read-only monitoring profile initially |
| Retail worker | `retail-georgia` VPS | Outbound polling only | Read-only monitoring profile initially |
| Internal development workers | DevServer and future LAN boxes | Hub or direct LAN | Scoped coding/test/review profiles |

The detailed capability-to-role mapping and per-endpoint categorization live in
`docs/node-roles-and-capabilities.md`. This document covers the security reasoning; that
one covers the contract.

---

## 2. Actors

- **Control/operator (Ellie Home).** The human-facing operator plane. Initiates
  monitoring queries, approves remediation, coordinates releases. Highest trust, but its
  authority is still scoped per-capability — it does not get a blanket root token.
- **Hub.** The central relay/queue and inventory authority. Holds enrollment tokens,
  bearer `node_token`s, node/profile inventory, and audit routing. It is the most
  attractive single target: compromise of the hub exposes every enrolled node's queue.
- **Retail workers (`retail-betty`, `retail-georgia`).** Outbound-polling-only VPSes
  running customer-facing retail services. They default to monitoring-only access. They
  must never be trusted to receive or emit end-user data through Hermes Link
  (see asset notes and default rule below).
- **Development workers (DevServer and future LAN boxes).** Run scoped coding/test/review
  profiles. May receive real task dispatch, but only against explicitly allowlisted
  workdirs, profiles, and toolsets.

### Adversaries in scope

- A **paired-but-lower-trust peer** trying to read data or invoke actions above its
  granted capabilities (the cross-peer read gap below is exactly this).
- A **network attacker** observing or replaying transport (the hub HMAC replay gap below).
- A **compromised retail VPS** attempting to pivot: use its enrolled credentials to reach
  other nodes' prompts/results, or to dispatch arbitrary tasks.
- A **stolen enrollment or node token / shared secret** used from an unexpected host.

Out of scope for this document: host-level compromise of the operator workstation itself,
supply-chain attacks on the Python runtime, and physical access.

---

## 3. Assets to protect

| Asset | Where it lives | Sensitivity |
|---|---|---|
| Task **prompts** | direct-mode `tasks`, hub `hub_tasks.prompt` | Prompts can carry instructions, paths, and context. Sensitive. |
| Task **results** (stdout/stderr, exit codes, artifacts) | task rows, returned files | May reveal system internals, secrets echoed by tools. Sensitive. |
| **Credentials** | shared HMAC secrets, bearer `node_token`s, enrollment tokens | Compromise grants impersonation. Highest sensitivity. |
| **Staged files** | `files/incoming` staging dir, `FileRecord` rows | Arbitrary uploaded content; may contain secrets or PII. Sensitive. |
| **Audit trail** | `audit` events | Integrity-critical: it is the record of who did what. Must remain truthful even when a node is unhealthy. |

**Default data rule (firm decision):** Retail task prompts and results **must not contain
end-user / customer data** by default. Retail nodes are monitoring-only; anything that
would require moving end-user data through Hermes Link requires a separate, explicit
operator decision and is disallowed until then.

---

## 4. Trust boundaries

1. **Public internet ↔ hub.** The hub is the only component with a public endpoint, and
   it must be **TLS-only**. Bearer tokens and HMAC signatures authenticate but do **not**
   encrypt; without TLS, prompts/results/tokens are exposed on the wire.
2. **Hub ↔ enrolled node.** Crossed by bearer `node_token` (polling) or the legacy signed
   fallback. The hub must enforce owner rules so a node can only see its own queue.
3. **Peer ↔ peer (direct mode).** Crossed by per-pair HMAC signatures. Pairing establishes
   *authentication*, not blanket *authorization* — a paired peer is not automatically
   entitled to another peer's data or to privileged actions.
4. **Operator ↔ everything.** The operator plane is trusted to initiate, but each action
   is still checked against a named capability and an owner/tenant rule.

---

## 5. Security principles

These are the firm principles the plan enforces:

1. **Pairing is not blanket administrative authority.** Completing a pairing or enrollment
   establishes identity only. What that identity may *do* is a separate, per-capability
   decision. A newly paired node gets the minimum, not the maximum.
2. **Authentication and authorization are separate checks.** "Is this a known, correctly
   signed/authenticated caller?" and "is this caller allowed to perform this action on
   this resource?" are two independent gates. Passing the first must never imply the
   second.
3. **Retail nodes default to monitoring-only access.** `retail-betty` and `retail-georgia`
   start with a read-only monitoring profile. No arbitrary task dispatch, no remediation,
   no release actions unless separately granted.
4. **Remediation and release actions require separately granted capabilities.** Service
   restarts, remediation, and staged/activated releases are gated behind their own
   capabilities (`remediation.restart-service`, `release.stage`, `release.activate`,
   etc.) and are never implied by monitoring access.
5. **Prompts, results, credentials, and staged files are sensitive data.** They are
   treated as confidential at rest and in transit, are owner-scoped, and are never logged
   in raw form (audit records prompt hashes/summaries, token prefixes only).
6. **TLS protects transport; HMAC or bearer tokens do not provide confidentiality by
   themselves.** Signing and bearer auth prove identity and integrity but leave the
   payload readable. Confidentiality depends on the TLS/ingress layer, which is mandatory
   for any non-LAN deployment.
7. **Monitoring must continue to report a service failure even if the Hermes agent itself
   is unhealthy.** Health/monitoring signals must not depend solely on the same agent
   process they are meant to watch; a dead or wedged Hermes agent must still surface as a
   failure to the operator, not as silence.
8. **Every remote action has an actor, target, capability, correlation ID, timestamps,
   and a bounded result.** Each action is auditable end-to-end: who invoked it, against
   what, under which capability, tied to a correlation ID, with created/finished
   timestamps and a size-bounded result. No unbounded or unattributed actions.

---

## 6. Known risks this plan closes

These are real, currently-unfixed gaps in the code as of Phase 0. They are documented here
as risks; the named later task fixes each.

### R1 — Cross-peer read of tasks and files (direct mode) — closed by Task 3

Direct-mode read endpoints (`GET /tasks/{id}`, `GET /tasks/{id}/result`,
`GET /files/{id}`, `GET /files`) only verify that the caller is *some* signed, paired
peer. They do **not** verify that the caller is the *same* peer who created that task or
uploaded that file. **Impact:** any paired peer can read any other paired peer's task
prompts, results, and files — a confidentiality break across the peer trust boundary. This
violates principles 2 (authz ≠ authn), 5 (sensitive data), and 8 (owner-scoped actions).
Task 3 introduces a per-peer record-ownership check so a peer can only read its own
records.

### R2 — Hub HMAC replay (hub mode) — closed by Task 4

The hub's legacy signed fallback path (`_require_node_or_signed`) verifies the HMAC
signature but passes `record_nonce=lambda _nonce: True` — a no-op. Because the nonce is
never recorded, a captured signed hub request can be **replayed** indefinitely.
**Impact:** an attacker who observes one signed hub request (e.g. a task dispatch) can
resend it, causing duplicate or unauthorized actions. This violates principle 6 (transport
integrity) and the replay-defense posture already present in direct mode. Task 4 wires the
hub's signed path to a real per-node nonce store.

### R3 — Capabilities are metadata, not enforced — closed by Task 5

`hermes_link/config.py`'s `default_capabilities()` produces a descriptive dict (profiles,
toolsets, `max_task_seconds`, file limits, etc.) that is **not enforced at request time** —
it is inventory metadata only. There is no default-deny authorization gate: any
authenticated caller can reach any endpoint its transport allows. **Impact:** the "retail
nodes are monitoring-only" and "remediation/release require separate grants" principles
(3, 4) are currently aspirational, not enforced. Task 5 replaces this with real
default-deny, request-time capability authorization using the vocabulary and bundles
defined in `docs/node-roles-and-capabilities.md`.

---

## 7. Open decisions — TBD, pending operator decision

The following are genuinely undecided. They are recorded here honestly as
**TBD — pending operator decision** so downstream tasks do not invent firm answers.

- **Hub hosting location / public hostname.** TBD — pending operator decision. Options
  under consideration: a dedicated management VPS vs a hardened control-plane service.
- **Canonical TLS / ingress mechanism.** TBD — pending operator decision. Options under
  consideration: Cloudflare Tunnel + Access, a private mesh VPN (e.g. WireGuard/Tailscale),
  or direct TLS termination. Whichever is chosen becomes the mandatory transport for
  non-LAN traffic (principle 6).
- **Which retail services / health endpoints count as "healthy."** TBD — pending operator
  decision. The exact per-service health signals for `retail-betty` and `retail-georgia`
  are not yet defined.
- **Exact retention periods.** TBD — pending operator decision. The retention
  *categories* (prompts/results, audit events, nonces, staged files) are firm; the periods
  are not. See `docs/node-roles-and-capabilities.md` for the category table.
- **Notification routing (immediate vs digest).** TBD — pending operator decision. Whether
  monitoring alerts fire immediately, batch into a digest, or both.
- **Whether remediation ever runs without approval.** TBD — pending operator decision.
  Default posture is approval-required; a fully-automatic remediation mode is not
  authorized unless the operator decides otherwise.
- **Whether Hermes Kanban should own dev task graphs.** TBD — pending operator decision.
  Ownership of development task graphs is not yet assigned.
