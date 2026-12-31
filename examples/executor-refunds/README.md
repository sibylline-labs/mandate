# Executor Refunds Quickstart (`examples/executor-refunds`)

Run passkey-signed, monotonically bounded autonomous refunds with `@sibylline-labs/mandate` and `@sibylline-labs/mandate-executor` in under 2 minutes — zero external accounts, zero cloud services, zero third-party runtime dependencies.

## Prerequisites

- **Node.js `>= 20`** (uses native WebCrypto ES256 P-256)

## Run in 60 Seconds

```bash
npm install @sibylline-labs/mandate @sibylline-labs/mandate-executor
npm start
```

> **Note:** This standalone quickstart uses `createSoftAuthenticator` from `@sibylline-labs/mandate/testing` and `createMemoryAuthority` from `@sibylline-labs/mandate` so it runs offline with no browser or server setup. In production, root mandates come from a real WebAuthn passkey ceremony (`navigator.credentials.get`) and stateful spends target a Tier 2 Mandate Authority.

## What It Demonstrates

1. **WYSIWYS passkey root signing**: Signs a root Mandate covering `mandate:refund:issue?amount_cents=10000&currencies=EUR,USD&merchant=url:shop.example/acme` (`$100` cap, USD/EUR, `max_depth: 1`).
2. **Monotonic `narrows()` attenuation**: Root agent derives a narrower sub-agent Mandate (`$25 USD`, `url:shop.example/acme/orders`) and proves a widening attempt (`$500`) fails with `widened`.
3. **Autonomous Tier 1 approval**: `createMandateApproval` + `guardMandateHandler` approve an `$18.50 USD` refund with zero click-prompt and strip `_mandate` before business logic runs.
4. **Structured escalation**: Out-of-scope refunds (`$75 USD` or `GBP`) fail closed with `not_covered` and emit a `sign_url` for a one-tap passkey upgrade.
5. **Fail-closed tamper rejection**: Flipping 1 byte of the WebAuthn signature returns `"denied"` (`invalid_signature`, `tamper: true`, `sign_url: null`).
6. **Tier 2 stateful enforcement**: `createMemoryAuthority` enforces `max_uses: 1` (verifying the JWKS ES256 `MandateStamp`, then returning `exhausted`) and instant `revoke()` (`revoked`) without ever printing `mnd_` bearer handles.

## Drop-In Executor App Router (`withMandateApprovals`)

Inside a full [Executor](https://executor.sh) app built with `apps`, attach the exact same `mapRefundScope` and `verifier` to your router with `withMandateApprovals`:

```ts
import { defineApp, router } from "apps";
import { createMandateVerifier, withMandateApprovals } from "@sibylline-labs/mandate-executor";
import { mapRefundScope, REFUND_REGISTRY } from "./scopes.mjs";

const verifier = createMandateVerifier({
  registry: REFUND_REGISTRY,
  offline: { expectedRpId: "refunds.example", enrolledRootKeys }, // public JWKs of the passkeys allowed to approve refunds
  signUrl: ({ scope }) => `https://signer.example/mandates/sign?scope=${encodeURIComponent(scope)}`,
});

export default defineApp({}, {
  tools: withMandateApprovals(router({ /* queries and mutations */ }), mapRefundScope, verifier),
});
```

See [`../executor-app/README.md`](../executor-app/README.md) for the complete deployable Executor app with SQLite audit tables and a React 19 passkey UI.
