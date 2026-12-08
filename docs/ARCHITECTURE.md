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
5. The ECDSA P-256 signature (ASN.1 DER converted strictly to 64-byte IEEE P1363, or 64-byte raw P1363) must verify over `authenticatorData || SHA-256(clientDataJSON)`.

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

## 8. CLI Command Execution (`argv_sha256` Pinning)

`mandate exec --scope <scope> -- <cmd> [args...]` computes `argv_sha256 = hex(SHA-256(canonicalJson([cmd, ...args])))` and binds or checks it against the verified scope before spawning `<cmd>` with `shell: false`. Any mismatch or verification failure exits non-zero without spawning the child process.

## 9. Executor Approval Middleware & MCP Gateway Middleware

Two pure WebCrypto/Fetch workspace middleware packages adapt Mandate verification directly onto tool execution boundaries without introducing runtime dependencies (`"dependencies": {}`):

### Executor Approvals (`@sibylline-labs/mandate-executor`)

`withMandateApprovals(router, scopeMapper, verifier)` and `withMandateApproval(operation, scopeMapper, verifier)` compose directly over Executor's `withApprovals` / `Approval<Input>` (`apps` optional `peerDependency` so host framework symbols stay single-instance). The zero-`apps` subpath `@sibylline-labs/mandate-executor/core` exports `createMandateVerifier`, `createMandateApproval`, `createMandatePolicyPicker`, `withMandateApprovalsWith`, and `guardMandateHandler`.

- **In-bounds grant**: valid Tier 1 offline `mandate-proof@1` bundle (with synchronous post-await in-process `max_uses` accounting) or Tier 2 online `mnd_` handle spend returns `"approved"` with zero browser click-prompt.
- **Tamper / revocation fail-closed**: invalid signatures, challenge mismatches, missing `UP`/`UV`, widened bounds, revoked handles, holder-session mismatches (`mandate_out_of_path`), malformed credentials, or throwing `scopeMapper` calls ALWAYS return `"denied"`, never increment `max_uses`, and never mint a `sign_url`.
- **Actionable escalation**: missing, out-of-bounds (`not_covered`), expired, or exhausted authority invokes `onMandateRequired` with a redacted `MandateRequiredPayload` carrying `code`, `scope`, plain-English `description`, and an Authority-minted or configured `sign_url`.

### MCP Server & HTTP JSON-RPC Gateway (`@sibylline-labs/mandate-mcp`)

`createMcpMandateMiddleware` inspects MCP `tools/call` requests across `handleToolCall`, `handleJsonRpc` (single and batch), `wrapFetchHandler`, and `wrapToolHandler`:

1. Extracts Mandate credentials in precedence order: `params._meta.mandate`, request context metadata, `X-Mandate` / `X-Mandate-Proof` headers (with optional `X-Mandate-Session`), and opt-in `params.arguments._mandate`.
2. Maps `(toolName, args, context) -> scope | null` (unmapped tools pass through; non-`tools/call` methods such as `initialize` and `tools/list` pass through untouched).
3. Verifies Tier 1 offline or Tier 2 online (with optional JWKS `MandateStamp` verification) and strips `X-Mandate*` headers before forwarding upstream in `wrapFetchHandler`.
4. Returns structured `mandate_required` responses (`isError: true` + `structuredContent`, or JSON-RPC `-32003` error) containing `code`, `scope`, `description`, and `sign_url` while redacting any `mnd_` / `mct_` bearer credentials.
