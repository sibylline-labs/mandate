# Mandate

[![CI](https://github.com/sibylline-labs/mandate/actions/workflows/ci.yml/badge.svg)](https://github.com/sibylline-labs/mandate/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/%40sibylline-labs%2Fmandate.svg)](https://www.npmjs.com/package/@sibylline-labs/mandate)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-emerald.svg)](packages/core/package.json)

Passkey-signed, monotonically attenuating cryptographic authority for AI agents and agent browsers.

> **[Try Live with Touch ID → https://docs.sibylline.group/mandate/playground/](https://docs.sibylline.group/mandate/playground/)**
> Sign a real WebAuthn ES256 root mandate, attenuate child scopes live with `narrows()`, verify an Edge HTTP Request PoP (`mandate-pop+jws`) in `< 1 ms`, and flip a single byte to watch pure browser WebCrypto fail closed. Zero backend, zero account required.

`@sibylline-labs/mandate` is the zero-dependency, pure WebCrypto reference implementation of **Mandate Spec v1**. It runs identically on **Node.js (`>= 20`)**, **Bun**, **Cloudflare Workers (`workerd` without `nodejs_compat`)**, and **browsers**.

## Why Mandate

AI agent gateways and anti-fraud edge teams face a false choice between per-call approval popups (click fatigue) and unbounded static API keys (blind trust). Mandate anchors agent authority in a hardware-backed human passkey ceremony (WebAuthn ES256, `UP=1` and `UV=1`) that delegates narrowly scoped, expiring authority to an agent. Each agent can monotonically attenuate that authority further to sub-agents — narrowing scopes, shortening expiry, and reducing depth/uses — and prove live key possession on every HTTP request via `X-Mandate-Pop` (`mandate-pop+jws`).

```mermaid
flowchart LR
  H["Human Signer<br/>WebAuthn ES256 (UP=1, UV=1)"] -->|"root_digest challenge<br/>binds root cnf.jwk"| R["Root Mandate<br/>mandate-proof@1"]
  R -->|"narrows() + ES256 JWS<br/>mandate-link+jws"| L["Leaf Agent / Browser<br/>holds leaf cnf.jwk"]
  L -->|"X-Mandate-Proof +<br/>X-Mandate-Pop (ES256)"| E["Edge / MCP / Executor<br/>&lt; 1 ms Pure WebCrypto"]
  E -.->|"Optional Tier 2<br/>instant revoke & max_uses"| A["Online Authority<br/>mandate-authority@1 (JWKS)"]
```

## Two Verification Tiers

1. **Tier 1 — Stateless Offline Proof & HTTP PoP (`mandate-proof@1` + `mandate-pop+jws`)**: 100% server-free verification over pure WebCrypto (`< 1 ms` per check). The human's WebAuthn passkey signs a canonical root request binding an agent's ephemeral P-256 key (`cnf.jwk`). Each delegation hop is a compact ES256 JWS (`typ: "mandate-link+jws"`) linked by `parent_digest`. For HTTP/edge APIs, the leaf agent signs a short-lived ES256 PoP (`typ: "mandate-pop+jws"`) binding `method`, `origin`, `path`, `query`, `body_sha256`, `iat`, `jti`, and `chain_digest` against a pluggable `ReplayStore`.
2. **Tier 2 — Stateful Online Authority (`mandate-authority@1`)**: Open HTTP + JWKS protocol adding instant subtree revocation, single-session holder locks, ancestor-charged `max_uses` budgets, async `request -> sign -> claim` approval flows, and cumulative [spend holds](docs/ARCHITECTURE.md#spend-holds) with sign/revoke [wake events](docs/ARCHITECTURE.md#wake-events). Includes a zero-dependency HTTP client, JWKS `MandateStamp` verifier, and in-memory reference authority (`createMemoryAuthority`).

> **Security boundary:** Stateless Tier 1 proofs cannot enforce cross-process `max_uses` counts or pre-expiry instant revocation without shared state. Pair Tier 1 HTTP PoP with short TTLs and a shared `ReplayStore` at the edge, and upgrade to a Tier 2 Authority whenever single-use spend or instant revocation is required. See the full [Threat Model & Security Analysis](docs/THREAT-MODEL.md).

## Packages & Examples

| Package / Example | Purpose | Runtime dependencies |
|---|---|---|
| [`@sibylline-labs/mandate`](packages/core/) | Mandate Spec v1 core verifier, HTTP Request PoP (`signHttpRequest` / `verifyHttpRequest`), `narrows()` lattice, `CORE_MANDATE_REGISTRY` / `GOVERNANCE_MANDATE_REGISTRY`, Tier 2 Authority client/JWKS verifier, and CLI | `dependencies: {}` |
| [`@sibylline-labs/mandate-executor`](packages/executor/) | Drop-in `withMandateApprovals(router, scopeMapper, verifier)` middleware for [Executor](https://executor.sh) (`withApprovals` / `Approval<Input>`) | `dependencies: {}` (peers: `@sibylline-labs/mandate`, optional `apps`) |
| [`@sibylline-labs/mandate-mcp`](packages/mcp/) | MCP JSON-RPC & Fetch HTTP gateway middleware (`_meta.mandate` / `X-Mandate` -> `mandate_required` + `sign_url`) | `dependencies: {}` (peer: `@sibylline-labs/mandate`) |
| [`@sibylline-labs/mandate-payments`](packages/payments/) | Mandate-gated payment-rail adapters for Crossmint Agent Cards/Checkouts and AgentCard virtual cards (`payments:spend`, `X-Mandate-Pop`, cumulative caps, `Idempotency-Key`, cascade revoke) | `dependencies: {}` (peer: `@sibylline-labs/mandate`) |
| [`@sibylline-labs/mandate-lab`](packages/lab/) | Attack lab CLI and browser-safe engine: replays five AP2 v0.2 / Verifiable Intent v0.1 protocol failures, then runs Mandate on the same inputs (`bunx @sibylline-labs/mandate-lab`) | `dependencies: {}` |
| [`examples/edge-agent-auth`](examples/edge-agent-auth/) | Standalone zero-dep Fetch / Cloudflare Worker edge verifier for Agent Browsers (`mandate:browser:act` + HTTP PoP, `< 1 ms`) | `@sibylline-labs/mandate` |
| [`examples/executor-app`](examples/executor-app/) | Deployable Mandate Executor app with React 19 passkey UI, SQLite audit log, and `review-refunds` + `github-merge` demos | Executor app manifest |
| [`examples/mandate-pay`](examples/mandate-pay/) | Turnkey, forkable Mandate Pay Executor app template for Crossmint Agent Checkouts, AgentCard v2, and `brief:read` guardrails (Local Executor + Cloud) | Executor app manifest |
| [`examples/cloudflare-alchemy`](examples/cloudflare-alchemy/) | Self-hosted single-tenant Tier 2 authority + JWKS on one Cloudflare Worker and one SQLite Durable Object, deployed with Alchemy (attenuation, atomic spend caps, idempotent spends, cascade revocation) | `@sibylline-labs/mandate` |
| [`examples/executor-refunds`](examples/executor-refunds/) | Standalone `< 5`-min zero-account Executor refunds quickstart (Tier 1 offline + Tier 2 online) | `@sibylline-labs/mandate`, `@sibylline-labs/mandate-executor` |
| [`examples/mcp-gateway`](examples/mcp-gateway/) | Standalone `< 5`-min zero-account local HTTP MCP JSON-RPC 2.0 gateway quickstart | `@sibylline-labs/mandate`, `@sibylline-labs/mandate-mcp` |
| [`examples/git-commit-guard`](examples/git-commit-guard/) | Standalone `< 5`-min zero-account git `pre-push` hook + `mandate exec` `argv_sha256` quickstart | `@sibylline-labs/mandate` |
| [`examples/payment-rails`](examples/payment-rails/) | Standalone Crossmint & AgentCard payment-rails demo (zero-account mock dry-run + live credentials quickstart) | `@sibylline-labs/mandate`, `@sibylline-labs/mandate-payments` |

## Install

```bash
npm install @sibylline-labs/mandate
# Optional middleware & adapter packages:
npm install @sibylline-labs/mandate-executor
npm install @sibylline-labs/mandate-mcp
npm install @sibylline-labs/mandate-payments
```

Zero third-party runtime dependencies across all published packages (`"dependencies": {}`).

## Quickstart

### Enrol the passkeys you trust

A proof carries its own root public key, so a valid signature does not say whose it is. Every offline verifier needs `enrolledRootKeys`: the P-256 public JWKs of the passkeys your users enrolled, or a function that looks them up.

```ts
const enrolledRootKeys = [{ kty: "EC", crv: "P-256", x: "...", y: "..." }];

// Or look them up. `principal` is signed; `credentialId` is not, so use it only to find keys.
const lookup = async ({ credentialId, principal }) => directory.passkeysFor(principal, credentialId);
```

- A root signed by any other key is refused with `root_key_not_enrolled`, and so is every chain delegated from it.
- With no keys configured, **every root is refused**. `allowUnenrolledRoot: true` accepts any passkey: anyone can then sign themselves any scope, so use it only where the result grants nothing, such as a demo or a proof viewer.
- **Upgrading from 0.4 or earlier**: those versions accepted any passkey. Add `enrolledRootKeys` to `verifyOfflineProof`, `verifyHttpRequest`, and the `offline` options of the MCP, Executor, and payment packages, and `--enrolled-key` to `mandate verify` and `mandate exec`.

### Edge HTTP Request Proof-of-Possession (`< 1 ms`, Cloudflare Workers / Fetch)

```ts
import {
  CORE_MANDATE_REGISTRY,
  createMemoryReplayStore,
  signHttpRequest,
  verifyHttpRequest,
} from "@sibylline-labs/mandate";

// Agent side: sign the exact outgoing HTTP request with the leaf cnf.jwk private key
const signed = await signHttpRequest(
  { method: "GET", url: "https://api.bank.example/v1/accounts?limit=10" },
  attenuatedProof,
  leafAgentPrivateKey,
);

const req = new Request("https://api.bank.example/v1/accounts?limit=10", {
  method: "GET",
  headers: signed.headers, // X-Mandate-Proof + X-Mandate-Pop (ES256)
});

// Edge Worker / API side: verify WebAuthn root + chain + leaf cnf.jwk PoP + replay store
const replayStore = createMemoryReplayStore();
const res = await verifyHttpRequest(req, {
  expectedRpId: "bank.example",
  expectedRequestOrigin: "https://api.bank.example",
  enrolledRootKeys, // public JWKs of the passkeys your users enrolled
  registry: CORE_MANDATE_REGISTRY,
  replayStore,
});

if (!res.ok) {
  return new Response(JSON.stringify({ code: res.code, detail: res.detail }), { status: 401 });
}
console.log("Verified agent request:", res.chainDigest, res.pop.jti);
```

### Verify an Offline Proof & Narrowing Lattice (`narrows`)

```ts
import {
  CORE_MANDATE_REGISTRY,
  describeMandateScope,
  narrows,
  verifyOfflineProof,
} from "@sibylline-labs/mandate";

const parent = ["mandate:browser:act?ops=write&origin=app.bank.example"];
const child = "mandate:browser:act?ops=read&origin=app.bank.example";

narrows(parent, child, { registry: CORE_MANDATE_REGISTRY }); // true (`read` <= `write`)
describeMandateScope(child, CORE_MANDATE_REGISTRY); // "Let a browser agent read on app.bank.example"

const result = await verifyOfflineProof(proofJson, {
  expectedRpId: "bank.example",
  enrolledRootKeys,
  registry: CORE_MANDATE_REGISTRY,
  requiredScope: child,
});
if (!result.ok) throw new Error(`Denied: ${result.code} — ${result.detail}`);
```

> Use `CORE_MANDATE_REGISTRY` for general agent/browser/HTTP/CLI/file/git scopes, `GOVERNANCE_MANDATE_REGISTRY` for workflow/governance presets, or `MANDATE_REGISTRY` (the combined union).

### CLI (`npx @sibylline-labs/mandate`)

```bash
# Inspect a proof and render every signed scope in plain English
npx @sibylline-labs/mandate inspect proof.json

# Verify an offline proof against an expected scope and RP ID
npx @sibylline-labs/mandate verify proof.json --enrolled-key passkey.jwk.json --rp-id example.com --scope "mandate:work:admin?work_ref=github:acme/repo"

# Attenuate a proof to a narrower child bundle
npx @sibylline-labs/mandate attenuate --proof parent.json --key agent-key.jwk.json \
  --scope "mandate:exec:run?argv_sha256=<sha256>" --exp 1900000000 --out child.json

# Gate command execution with canonical argv_sha256 pinning
npx @sibylline-labs/mandate exec --proof child.json --enrolled-key passkey.jwk.json --scope "mandate:exec:run" -- git status --short
```

### Executor Approval Middleware (`@sibylline-labs/mandate-executor`)

```ts
import { defineApp, router } from "apps";
import { createMandateVerifier, withMandateApprovals } from "@sibylline-labs/mandate-executor";

const verifier = createMandateVerifier({
  offline: { expectedRpId: "example.com", enrolledRootKeys },
  signUrl: ({ scope }) => `https://signer.example.com/sign?scope=${encodeURIComponent(scope)}`,
});

export default defineApp({}, {
  tools: withMandateApprovals(
    router({ /* queries and mutations */ }),
    ({ toolName, toolInput }) => (toolName === "refunds.issue"
      ? `mandate:refund:issue?amount_cents=${Number((toolInput as { amountCents: number }).amountCents)}&currencies=USD`
      : null),
    verifier,
  ),
});
```

### MCP Gateway Middleware (`@sibylline-labs/mandate-mcp`)

```ts
import { createMcpMandateMiddleware } from "@sibylline-labs/mandate-mcp";

const mandate = createMcpMandateMiddleware({
  scopeMapper: (toolName, args) => (toolName === "issue_refund"
    ? `mandate:refund:issue?amount_cents=${Number(args.amountCents)}&currencies=USD`
    : null),
  offline: { expectedRpId: "example.com", enrolledRootKeys },
  signUrl: ({ scope }) => `https://signer.example.com/sign?scope=${encodeURIComponent(scope)}`,
});

export const fetchHandler = mandate.wrapFetchHandler(upstreamMcpHandler);
```

### Verify a Tier 2 `MandateStamp` against JWKS

```ts
import { verifyMandateStamp } from "@sibylline-labs/mandate";

const check = await verifyMandateStamp(stamp, jwks, { expectedOrgId: "org_01J..." });
if (!check.verified) {
  throw new Error(`Stamp rejected: ${check.reason}`);
}
```

## Golden Test Vectors

80 language-agnostic JSON test vectors live in [`vectors/`](vectors/) (`offline-v1.json`, `narrows-v1.json`, `stamp-v1.json`, `legacy-attestation-v1.json`, and `http-pop.json`) so implementations in Go, Rust, Python, Swift, or Java can prove wire-level interoperability. The same suite runs in CI across **Node.js (20/22/24)**, **Bun**, and **Cloudflare `workerd`** (zero `nodejs_compat`).

## Documentation

- [Threat Model & Security Analysis](docs/THREAT-MODEL.md)
- [Architecture & Wire Specification](docs/ARCHITECTURE.md)
- [Interactive Touch ID & Edge PoP Playground](https://docs.sibylline.group/mandate/playground/) ([local guide](playground/README.md))
- [Edge Agent Auth Cloudflare Worker Example](examples/edge-agent-auth/README.md)
- [Payment Rails Demo (Crossmint & AgentCard)](examples/payment-rails/README.md)
- [Self-Hosted Authority on Cloudflare (Alchemy)](examples/cloudflare-alchemy/README.md)
- [Tier 2 Online Authority OpenAPI 3.1 Spec](docs/openapi/mandate-v1.yaml)
- [Error Codes Reference](docs/ERRORS.md)
- [Repository Layout](docs/dev/LAYOUT.md)
- [Documentation Index](docs/README.md)
- [Hosted Docs (`docs.sibylline.group/mandate`)](https://docs.sibylline.group/mandate)

## Contributing

Contributions are welcome — bug reports, specification feedback, additional golden test vectors, cross-language verifiers, and pull requests. See [CONTRIBUTING.md](CONTRIBUTING.md) to get started.

## Security

Please report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

MIT License — see [LICENSE](LICENSE).
