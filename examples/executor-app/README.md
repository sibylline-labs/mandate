# Mandate for Executor (`examples/executor-app`)

Deployable [Executor](https://executor.sh) app demonstrating `@sibylline-labs/mandate-executor` (`withMandateApprovals`) with a React 19 UI, app-scoped SQLite audit storage, and two worked autonomous workflows:

- **`review-refunds` (`refunds.issue`)**: enforces numeric upper bounds (`int` `amount_cents`) and allowed currency sets (`set` `currencies`).
- **`github-merge` (`github.mergePr`)**: enforces hierarchical repository containment (`ref` `github:<org>/<repo>`), allowed target branch (`enum` `branch`), and required labels (`set` `labels`).

## What the App Includes

- `index.ts` & `demo-tools.ts`: `defineApp` wrapping `refunds.issue` and `github.mergePr` with `withMandateApprovals`, plus `mandate.{configure,getConfig,inspect,verify,requestAuthority,recentDecisions}`.
- `scopes.ts`: custom `MandateRegistry` extending `MANDATE_REGISTRY` with `refund:issue` and `github:merge`.
- `migrations/0001_mandate_audit.sql`: SQLite schema for verifier config, redacted decision audit trail, and demo refund/merge records.
- `ui/`: React 19 + Tailwind v4 SPA (`apps/client` + `apps/react`) for WYSIWYS canonical request preview, browser WebAuthn passkey signing, ephemeral in-memory attenuation, proof inspection/verification, and live decision monitoring with clickable `sign_url` escalation links.

## Local Verification Against `executor serve`

From the repository root:

```bash
bun run test:executor-e2e
```

This spawns an isolated local `executor serve` instance alongside an in-process Tier 2 Mandate Authority, bundles and deploys `examples/executor-app` (including `migrations/` and `ui/`), and verifies autonomous execution, bounds denial + `sign_url`, tamper rejection, and MCP gateway enforcement end-to-end.
