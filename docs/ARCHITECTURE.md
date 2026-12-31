# Mandate Architecture & Wire Specification (v1)

## Overview

Mandate defines a two-tier cryptographic authorization framework anchored in hardware-backed human passkeys (WebAuthn ES256 P-256).

- **Tier 1 (`mandate-proof@1`) — Stateless Offline Proof**: Self-contained proof bundle verifiable in pure WebCrypto with zero network calls (`< 1 ms`). Suitable for short-lived authorizations, MCP gateways, CLI command gating, and air-gapped environments.
- **Tier 2 (`mandate-authority@1`) — Stateful Online Authority**: HTTP + JWKS authority protocol adding instant subtree revocation, single-session holder binding, ancestor-charged `max_uses` budgets, and async `request -> sign -> claim` ceremonies.

> **Security boundary:** Tier 1 offline verification cannot enforce cross-process `max_uses` accounting or pre-expiry instant revocation without shared state. Pair Tier 1 with short expiration windows and use Tier 2 whenever single-use spend limits or immediate revocation are required.

## 1. Canonical Serialization & Digests

All digests are computed over deterministic UTF-8 canonical JSON (`canonicalJson`):

- Object keys are sorted recursively in UTF-16 code-point order with no insignificant whitespace.
- Object properties with `undefined` values are omitted; `undefined` array elements serialize as `null`.
- Digests are 43-character unpadded base64url SHA-256 (`base64url(SHA-256(UTF-8(canonicalJson(v))))`).

## 2. WebAuthn Root Challenge

Before signing a root mandate, the ceremony displays the plain-English scope sentences (`describeMandateScope`) alongside the canonical root request bytes. The WebAuthn `challenge` is:

```text
root_digest = base64url(SHA-256(UTF-8(canonicalJson(root_request))))
```

Verification floor:

1. Public key must be an ECDSA P-256 (`ES256`, COSE alg `-7`) JWK (`kty: "EC"`, `crv: "P-256"`).
2. `clientDataJSON` must parse as JSON with `type === "webauthn.get"` and `challenge === root_digest` (and exact `origin` match when pinned).
3. `authenticatorData` must be at least 37 bytes with both User Presence (`UP`, bit 0, `0x01`) and User Verification (`UV`, bit 2, `0x04`) set.
4. When `rpId` is pinned, `authenticatorData[0..32]` must equal `SHA-256(UTF-8(rpId))`.
5. The ECDSA P-256 signature (ASN.1 DER converted strictly to 64-byte IEEE P1363; raw P1363 only with `allowRawP1363: true`) must verify over `authenticatorData || SHA-256(clientDataJSON)`.

### Enrolled Root Keys

The proof carries the root's public key, so the checks above prove that some passkey signed, not whose. `verifyOfflineProof` then compares that key's `x` and `y` with `enrolledRootKeys`: a list of P-256 public JWKs, or a function that returns them for one root. It does this before it reads links, expiry, or scope, and refuses with `root_key_not_enrolled`. With no keys configured it refuses every root, unless the caller sets `allowUnenrolledRoot: true` ([threat model, section 3.8](THREAT-MODEL.md#38-self-signed-roots)).

## 3. Scope Grammar & `narrows()` Lattice

### Grammar

Canonical scope URIs take the form:

```text
mandate:<domain>:<action>[@<version>][?<key>=<value>(&<key>=<value>)*]
```

The parser also accepts the legacy alias prefix `sr:us:mandate:` for interoperability.

Bounds and hygiene:

- Maximum length: 512 characters; maximum 16 query parameters; maximum 16 scopes per bundle.
- Query keys are strictly code-point sorted in canonical form; duplicate keys and wildcards (`*`) are rejected.
- Parameter values containing bearer prefixes (`mnd_` or `mct_`, case-insensitive) are rejected so credentials never leak into signed scopes or audit receipts.

### 6-Type Containment Lattice

A child scope is covered when **one** parent scope covers the entire child scope (parameters are never merged across parent scopes). Every parent scope is scanned, and `coveringScope` returns the lexicographically least covering literal so decisions are independent of bundle ordering.

| Type | Wire format | Containment (`child <= parent`) |
|---|---|---|
| `int` | Non-negative decimal integer within `[min, max]` | `Number(child) <= Number(parent)` |
| `timestamp` | UTC ISO 8601 interval `START/END` (`YYYY-MM-DDTHH:MM:SSZ/...`) | `child.start >= parent.start && child.end <= parent.end` |
| `set` | Strictly ascending comma-separated elements | Every child element is in parent set (`⊆`) |
| `level` | Ordered enum list `values` (ascending authority) | `indexOf(child) <= indexOf(parent)` |
| `enum` | Exact token (optionally closed by `values`) | `child === parent` |
| `ref` (`work_ref` alias) | Provider-prefixed reference (`linear:`, `github:`, `url:`, `path:`, or custom) | Equal literals, built-in provider hierarchy (`github:`, `url:`, `path:`), or pluggable `refContains(parent, child)` oracle |

Role scopes (`role:<name>@<N>`) cover lower-or-equal versions of the same role (`M <= N`) and any role-eligible verb granted by version `N`, bounded by `work_ref` containment. Direct-root-only verbs enforce `max_depth === 0` and zero delegation hops.

## 4. Tier 1 Chained Offline Delegation (`mandate-proof@1`)

1. The human-signed `root.request` may carry `cnf: { jwk }` binding the root agent's ephemeral P-256 public key.
2. Each link `i` (`1..k <= root.request.max_depth`) is a compact ES256 JWS (`alg: "ES256"`, `typ: "mandate-link+jws"`) signed by hop `i - 1`'s `cnf.jwk`.
3. Each link payload commits to `parent_digest = base64url(SHA-256(canonicalJson(parent)))`, `iat`, `exp`, `max_depth`, `max_uses`, `scopes`, and optional next `cnf.jwk`.
4. Verification checks every hop monotonically:
   - the proof, root, request, and link payload carry only declared keys
   - `links.length <= root.request.max_depth`
   - valid ES256 signature under `parent.cnf.jwk`
   - `link.parent_digest === expectedParentDigest`
   - `link.max_depth < parent.max_depth` and `link.max_depth >= 0`
   - `link.exp <= parent.exp` and `now < link.exp`
   - `link.max_uses <= parent.max_uses` and `link.max_uses >= 1`
   - `narrowsAll(parent.scopes, link.scopes)`
   - direct-root-only verbs forbid any delegation (`max_depth === 0`, `links.length === 0`)
   - when `requiredScope` is provided, `coveringScope(leaf.scopes, requiredScope) !== null`.

## 5. HTTP Request Proof-of-Possession (`mandate-pop+jws`)

To prevent bearer replay of a stolen `mandate-proof@1` bundle across HTTP requests, the leaf agent proves possession of its bound `cnf.jwk` private key on every request:

1. Request headers carry `X-Mandate-Proof` (base64url-encoded canonical JSON or single-line JSON of `mandate-proof@1`) and `X-Mandate-Pop` (compact ES256 JWS with `typ: "mandate-pop+jws"`).
2. The PoP payload commits to canonical JSON `{ v: 1, method, origin, path, query, body_sha256?, iat, jti, chain_digest }`.
3. `verifyHttpRequest()` verifies the full Tier 1 offline WebAuthn root (`UP=1, UV=1`) and attenuation chain, verifies `X-Mandate-Pop` against `leaf.cnf.jwk`, checks exact `chain_digest`, `method`, `origin`, `path`, `query`, and `body_sha256` equality, enforces freshness (`maxPopAgeSeconds` default `60`, `maxClockSkewSeconds` default `30`), checks scope coverage (default `mandate:http:request?methods=<METHOD>&target=url:<host><path>` or custom `scopeMapper`), and records `jti` in an optional pluggable `ReplayStore` only after every cryptographic and scope check passes.

## 6. Built-In Registries (`CORE_MANDATE_REGISTRY` & `GOVERNANCE_MANDATE_REGISTRY`)

`@sibylline-labs/mandate` splits its built-in registry into two independently valid, disjoint presets:

- `CORE_MANDATE_REGISTRY`: general open-standard agent, browser, HTTP, CLI/exec, file, and git verbs (`exec:run`, `tool:call`, `http:request`, `file:write`, `git:push`, `browser:act`).
- `GOVERNANCE_MANDATE_REGISTRY`: workflow, review, role delegation (`role:tpm`), secret, and deployment governance verbs.
- `MANDATE_REGISTRY`: full backwards-compatible union `{ ...CORE_MANDATE_REGISTRY, ...GOVERNANCE_MANDATE_REGISTRY }`.

## 7. Tier 2 Online Authority & `MandateStamp`

Online authorities issue bearer handles (`mnd_<orgUlid>_<43-char-secret>`) and one-time claim tokens (`mct_<43-char-secret>`), storing only SHA-256 hashes. Spending a use returns a `MandateStamp` containing a compact ES256 JWS (`typ: "mandate-use+jws"`) verifiable against `/.well-known/jwks.json` via `verifyMandateStamp()`.

The signed payload is a closed set: `use_id`, `mandate_id`, `root_id`, `scope`, `chain_digest`, `iat`, and optionally `iss` and `org_id`. `verifyMandateStamp()` refuses any other claim as `malformed`, because it may be a constraint the issuer relied on. An issuer can start signing a new claim only once the verifiers that read its stamps run a release that declares it.

### Spend Holds

`max_uses` counts purchases; a spend hold bounds their total. For a scope whose registry entry has an integer `max` parameter, every hop of the delegation line keeps `settled + active holds <= max`, in integer minor units.

| From | Event | To | Effect on every hop |
|---|---|---|---|
| none | `reserve` | `active` | the amount is held, or nothing is |
| `active` | `capture` (up to the held amount, once) | `captured` | the captured part settles, the rest is freed |
| `active` | `release` | `released` | the amount is freed |
| `active` | `expires_at` passes | `expired` | the amount is freed |
| `active` | any hop is revoked | `revoked` | the amount is freed |

A hop often signs several scopes. A purchase counts against every one that describes it, meaning every scope it could fall under once `max` is set aside (`spendCapsOf`). A limit the purchase does not state counts too, so leaving out the merchant does not avoid a merchant's cap. With `max=2000` for anything and `max=1000` for groceries, a grocery purchase uses up both, so groceries stay within 1000 and the total within 2000. Scopes that differ only in `max` are one cap, the largest. A purchase too large for any matching cap is refused, even when another scope covers it.

The four end states are final. Capture before moving money: a refused capture means the money must not move.

```ts
import { createSpendLedger, createSqlSpendStore, planSpend } from "@sibylline-labs/mandate";

// In a SQLite Durable Object that holds the whole delegation tree:
const ledger = createSpendLedger({ store: createSqlSpendStore(this.ctx.storage) });
const plan = planSpend(line, "mandate:payments:spend?currency=USD&max=1299", { registry }); // line: claims, root first
if (plan === null) return refuse("not_covered");

const held = ledger.reserve({ plan, idempotency_key: "order-81", ttl_seconds: 600 });
if (held._tag === "refused") return refuse(held.code);
const paid = ledger.capture({ hold_id: held.hold.hold_id });
if (paid._tag === "captured" && !paid.replayed) await chargeRail();
```

- **Atomicity.** The store port is synchronous, so no `await` can separate a check from its write. A store reached over the network cannot implement it. All hops of a line must live in one store.
- **Authentication.** The ledger trusts its caller. Verify the handle or proof first, and check that the hold belongs to the presented mandate.
- **Retries.** `replayed: true` means an earlier call already did this. If a crash separates the capture from the charge, retry the rail under its own idempotency key.
- **Clock.** Time comes from the ledger's host, never from an edge verifier. Money stays held until an operation ends the hold, and an ended hold stays ended if that clock later runs backwards.
- **Revocation.** Call `ledger.revoke(ids)` in the same transaction that revokes the nodes. It returns the holds it ended, so their rail authorizations can be voided.
- **Currencies.** A scope that lists several currencies has one cap, counted in raw minor units across all of them. Sign one scope per currency to cap them apart.
- **Expiry.** `reserve` ends overdue holds as it goes. `nextExpiry()` gives the time for an alarm that calls `expire()`. One call ends at most 100 holds, so with a longer backlog `reserve` can answer `cap_exceeded` until the backlog clears; call `expire()` until it returns nothing.

### Wake Events

A workflow that waits for a signature or must stop on revocation can be woken by a queue message instead of polling. `mandateRequestSignedEvent` and `mandateNodeRevokedEvent` build a `bus@1` record around a `bus-envelope@1` envelope:

| `type` | `action` | `subjects` | `facts` | Workflow event type |
|---|---|---|---|---|
| `mandate.request` | `signed` | `mandate:request:<id>`, `mandate:node:<id>` | `request_id`, `mandate_id` | `mandate-request-signed` |
| `mandate.node` | `revoked` | `mandate:node:<id>` | `mandate_id`, `root_id` | `mandate-node-revoked` |

```ts
const { revoked } = await authority.revoke(mandateId);
const records = revoked.map((id) => mandateNodeRevokedEvent({ org_id, mandate_id: id, root_id, actor, actor_trust: "operator", url, at }));
for (let i = 0; i < records.length; i += 100) {
  await env.EVENTS_QUEUE.sendBatch(records.slice(i, i + 100).map((body) => ({ body })));
}

// In the consumer:
const event = parseMandateWakeRecord(message.body);
if (event !== null) await instance.sendEvent({ type: MANDATE_WORKFLOW_EVENT_TYPES[event.bus.type], payload: event });
```

- A cascade sends one event per revoked mandate, so a waiter on a descendant wakes without knowing its ancestors.
- `delivery_id` depends only on the entity, so a repeated send can be dropped by id.
- An event is a hint and carries no authority. The waiter re-reads the authority (`claim`, or a new `reserve`) before acting.
- Send after the change commits, and keep a slow poll as the fallback: a queue failure must not undo a signature or a revocation.
- Cloudflare Workflows refuse `.` in event types, which is why `MANDATE_WORKFLOW_EVENT_TYPES` exists.

## 8. CLI Command Execution (`argv_sha256` Pinning)

`mandate exec --scope <scope> -- <cmd> [args...]` computes `argv_sha256 = hex(SHA-256(canonicalJson([cmd, ...args])))` and binds or checks it against the verified scope before spawning `<cmd>` with `shell: false`. Any mismatch or verification failure exits non-zero without spawning the child process.

## 9. Executor Approval Middleware & MCP Gateway Middleware

Two pure WebCrypto/Fetch workspace middleware packages adapt Mandate verification directly onto tool execution boundaries without introducing runtime dependencies (`"dependencies": {}`):

### In-process `max_uses` accounting for offline proofs

Both packages count Tier 1 uses inside one verifier instance:

- Each call charges one use to every hop of its chain: the root, each intermediate link, and the leaf. Counters are keyed by the hop's canonical digest, so minting more children never adds uses to a parent.
- The check and the charge run in one synchronous step after all signature checks. A refused call charges no hop.
- A verifier holds at most `offline.maxLocalUseEntries` counters (default 10,000). When it is full it drops expired counters. If it is still full, it refuses the call with `offline_use_capacity` and never drops an unexpired counter.

Counts are not shared between processes or isolates and are lost on restart. `verifyMcpToolCall` builds a new verifier for each call, so it does not count uses. Use Tier 2 when a limit must hold across them.

### Executor Approvals (`@sibylline-labs/mandate-executor`)

`withMandateApprovals(router, scopeMapper, verifier)` and `withMandateApproval(operation, scopeMapper, verifier)` compose directly over Executor's `withApprovals` / `Approval<Input>` (`apps` optional `peerDependency` so host framework symbols stay single-instance). The zero-`apps` subpath `@sibylline-labs/mandate-executor/core` exports `createMandateVerifier`, `createMandateApproval`, `createMandatePolicyPicker`, `withMandateApprovalsWith`, and `guardMandateHandler`.

- **In-bounds grant**: valid Tier 1 offline `mandate-proof@1` bundle (with in-process `max_uses` accounting on every hop) or Tier 2 online `mnd_` handle spend returns `"approved"` with zero browser click-prompt.
- **Tamper / revocation fail-closed**: invalid signatures, challenge mismatches, missing `UP`/`UV`, widened bounds, revoked handles, holder-session mismatches (`mandate_out_of_path`), malformed credentials, or throwing `scopeMapper` calls ALWAYS return `"denied"`, never increment `max_uses`, and never mint a `sign_url`.
- **Actionable escalation**: missing, out-of-bounds (`not_covered`), expired, or exhausted authority invokes `onMandateRequired` with a redacted `MandateRequiredPayload` carrying `code`, `scope`, plain-English `description`, and an Authority-minted or configured `sign_url`.

### MCP Server & HTTP JSON-RPC Gateway (`@sibylline-labs/mandate-mcp`)

`createMcpMandateMiddleware` inspects MCP `tools/call` requests across `handleToolCall`, `handleJsonRpc` (single and batch), `wrapFetchHandler`, and `wrapToolHandler`:

1. Extracts Mandate credentials in precedence order: `params._meta.mandate`, request context metadata, `X-Mandate` / `X-Mandate-Proof` headers (with optional `X-Mandate-Session`), and opt-in `params.arguments._mandate`.
2. Maps `(toolName, args, context) -> scope | null` (unmapped tools pass through; non-`tools/call` methods such as `initialize` and `tools/list` pass through untouched).
3. Verifies Tier 1 offline or Tier 2 online (with optional JWKS `MandateStamp` verification) and strips `X-Mandate*` headers before forwarding upstream in `wrapFetchHandler`.
4. Returns structured `mandate_required` responses (`isError: true` + `structuredContent`, or JSON-RPC `-32003` error) containing `code`, `scope`, `description`, and `sign_url` while redacting any `mnd_` / `mct_` bearer credentials.
