# Mandate

Passkey-signed, monotonically attenuating cryptographic authority for AI agents.

`@sibylline-labs/mandate` is the zero-dependency, pure WebCrypto reference implementation of **Mandate Spec v1**. It runs identically on Node.js (`>= 20`), Bun, Cloudflare Workers (`workerd` without `nodejs_compat`), and browsers.

## Why Mandate

AI agent gateways typically force a false choice between per-call approval popups (click fatigue) and unbounded static API keys (blind trust). Mandate gives a human operator a hardware-backed passkey ceremony (WebAuthn ES256, `UP=1` and `UV=1`) that delegates narrowly scoped, expiring authority to an agent. Each agent may attenuate that authority further to sub-agents — narrowing scopes, shortening expiry, reducing remaining depth and uses — and never widening it.

## Two Verification Tiers

1. **Tier 1 — Stateless Offline Proof (`mandate-proof@1`)**: 100% server-free verification over pure WebCrypto (`< 1 ms` per check). The human's WebAuthn passkey signs a canonical root request binding an agent's ephemeral P-256 key (`cnf.jwk`). Each delegation hop is a compact ES256 JWS (`typ: "mandate-link+jws"`) linked by `parent_digest`.
2. **Tier 2 — Stateful Online Authority (`mandate-authority@1`)**: Open HTTP + JWKS protocol adding instant subtree revocation, single-session holder locks, ancestor-charged `max_uses` budgets, and async `request -> sign -> claim` approval flows. Includes a zero-dependency HTTP client, JWKS `MandateStamp` verifier, and in-memory reference authority (`createMemoryAuthority`).

> **Security boundary:** Stateless Tier 1 proofs cannot enforce cross-process `max_uses` counts or pre-expiry instant revocation without shared state. Use short TTLs for Tier 1 proofs and upgrade to a Tier 2 Authority whenever single-use spend or instant revocation is required.

## Packages

| Package | Purpose | Runtime dependencies |
|---|---|---|
| [`@sibylline-labs/mandate`](packages/core/) | Mandate Spec v1 core verifier, `narrows()` lattice, Tier 2 Authority client/JWKS stamp verifier, and CLI | `dependencies: {}` |
| [`@sibylline-labs/mandate-executor`](packages/executor/) | Drop-in `withMandateApprovals(router, scopeMapper, verifier)` middleware for [Executor](https://executor.sh) (`withApprovals` / `Approval<Input>`) | `dependencies: {}` (peers: `@sibylline-labs/mandate`, optional `apps`) |
| [`@sibylline-labs/mandate-mcp`](packages/mcp/) | MCP JSON-RPC & Fetch HTTP gateway middleware (`_meta.mandate` / `X-Mandate` -> `mandate_required` + `sign_url`) | `dependencies: {}` (peer: `@sibylline-labs/mandate`) |
| [`examples/executor-app`](examples/executor-app/) | Deployable Mandate Executor app with React 19 passkey UI, SQLite audit log, and `review-refunds` + `github-merge` demos | Executor app manifest |
| [`examples/executor-refunds`](examples/executor-refunds/) | Standalone `< 5`-min zero-account Executor refunds quickstart (Tier 1 offline + Tier 2 online) | `@sibylline-labs/mandate`, `@sibylline-labs/mandate-executor` |
| [`examples/mcp-gateway`](examples/mcp-gateway/) | Standalone `< 5`-min zero-account local HTTP MCP JSON-RPC 2.0 gateway quickstart | `@sibylline-labs/mandate`, `@sibylline-labs/mandate-mcp` |
| [`examples/git-commit-guard`](examples/git-commit-guard/) | Standalone `< 5`-min zero-account git `pre-push` hook + `mandate exec` `argv_sha256` quickstart | `@sibylline-labs/mandate` |

## Install

```bash
npm install @sibylline-labs/mandate
# Optional middleware packages:
npm install @sibylline-labs/mandate-executor
npm install @sibylline-labs/mandate-mcp
```

Zero third-party runtime dependencies across all published packages (`"dependencies": {}`).

## Quickstart

### Verify an Offline Proof

```ts
import { verifyOfflineProof } from "@sibylline-labs/mandate";

const result = await verifyOfflineProof(proofJson, {
  expectedRpId: "example.com",
  requiredScope: "mandate:exec:run?argv_sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
});

if (!result.ok) {
  throw new Error(`Denied: ${result.code} — ${result.detail}`);
}
console.log("Verified chain digest:", result.chainDigest);
```

### Narrowing Lattice (`narrows`)

```ts
import { narrows, describeMandateScope } from "@sibylline-labs/mandate";

const parent = ["mandate:browser:act?ops=write&origin=docs.example.com"];
const child = "mandate:browser:act?ops=read&origin=docs.example.com";

narrows(parent, child); // true (`read` <= `write`)
describeMandateScope(child); // "Let a browser agent read on docs.example.com"
```

### Verify a Tier 2 `MandateStamp` against JWKS

```ts
import { verifyMandateStamp } from "@sibylline-labs/mandate";

const check = await verifyMandateStamp(stamp, jwks, { expectedOrgId: "org_01J..." });
if (!check.verified) {
  throw new Error(`Stamp rejected: ${check.reason}`);
}
```

### CLI

```bash
# Inspect a proof and render every signed scope in plain English
npx mandate inspect proof.json

# Verify an offline proof against an expected scope and RP ID
npx mandate verify proof.json --rp-id example.com --scope "mandate:work:admin?work_ref=github:acme/repo"

# Attenuate a proof to a narrower child bundle
npx mandate attenuate --proof parent.json --key agent-key.jwk.json \
  --scope "mandate:exec:run?argv_sha256=<sha256>" --exp 1900000000 --out child.json

# Gate command execution with canonical argv_sha256 pinning
npx mandate exec --proof child.json --scope "mandate:exec:run" -- git status --short
```

### Executor Approval Middleware (`@sibylline-labs/mandate-executor`)

```ts
import { defineApp, router } from "apps";
import { createMandateVerifier, withMandateApprovals } from "@sibylline-labs/mandate-executor";

const verifier = createMandateVerifier({
  offline: { expectedRpId: "example.com" },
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
  offline: { expectedRpId: "example.com" },
  signUrl: ({ scope }) => `https://signer.example.com/sign?scope=${encodeURIComponent(scope)}`,
});

export const fetchHandler = mandate.wrapFetchHandler(upstreamMcpHandler);
```

## Golden Test Vectors

Language-agnostic JSON test vectors live in [`vectors/`](vectors/) so implementations in Go, Rust, Python, Swift, or Java can prove wire-level interoperability. The same suite runs in CI across **Node.js**, **Bun**, and **Cloudflare `workerd`** (without `nodejs_compat`).

## Documentation

- [Documentation Index](docs/README.md)
- [Architecture & Wire Specification](docs/ARCHITECTURE.md)
- [Tier 2 Online Authority OpenAPI 3.1 Spec](docs/openapi/mandate-v1.yaml)
- [Upstream Executor Native Approval Mode RFC](docs/UPSTREAM-EXECUTOR-RFC.md)
- [Interactive Touch ID Passkey Playground](playground/README.md)
- [Error Codes Reference](docs/ERRORS.md)
- [Repository Layout](docs/dev/LAYOUT.md)
- [Hosted Docs (`docs.sibylline.group/mandate`)](https://docs.sibylline.group/mandate)

## Contributing

Contributions are welcome — bug reports, specification feedback, additional golden test vectors, cross-language verifiers, and pull requests. See [CONTRIBUTING.md](CONTRIBUTING.md) to get started.

## Security

Please report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

MIT License — see [LICENSE](LICENSE).
