# Mandate for Executor (`examples/executor-app`)

Deployable [Executor](https://executor.sh) app demonstrating `@sibylline-labs/mandate-executor` (`withMandateApprovals`) with a React 19 UI, app-scoped SQLite audit storage, durable cold-isolate configuration, and two worked autonomous workflows:

- **`review-refunds` (`refunds.issue`)**: enforces numeric upper bounds (`int` `amount_cents`) and allowed currency sets (`set` `currencies`).
- **`github-merge` (`github.mergePr`)**: enforces hierarchical repository containment (`ref` `github:<org>/<repo>`), allowed target branch (`enum` `branch`), and required labels (`set` `labels`).

## What the App Includes

- `index.ts` & `demo-tools.ts`: async `defineApp(mandateAppRequirements, async (ctx) => ...)` wrapping `refunds.issue` and `github.mergePr` with `withMandateApprovals`, plus `mandate.{configure,getConfig,inspect,verify,requestAuthority,recentDecisions}`.
- `config.ts`: optional `mandateAuthority` app account (`defineProvider(...).many()` with `plain()` fields `expectedRpId`, `expectedOrigin`, `authorityUrl`, `signUrlTemplate`) plus SQLite `mandate_config` hydration helpers.
- `scopes.ts`: custom `MandateRegistry` extending `MANDATE_REGISTRY` with `refund:issue` and `github:merge`.
- `migrations/0001_mandate_audit.sql`: SQLite schema for verifier config, redacted decision audit trail, and demo refund/merge records.
- `ui/`: React 19 + Tailwind v4 SPA (`apps/client` + `apps/react`) for WYSIWYS canonical request preview, browser WebAuthn passkey signing, ephemeral in-memory attenuation, proof inspection/verification, and live decision monitoring with clickable `sign_url` escalation links.

## Cold-Isolate Configuration (`workerd`)

On hosted Executor (`workerd`), isolates recycle between requests and reset module-level variables:

1. **Approval middleware (`withMandateApprovals`)**: Executor's `ApprovalContext` does not expose `ctx.sql`. Link the optional `mandateAuthority` app account (with `plain()` fields `expectedRpId`, `expectedOrigin`, `authorityUrl`, and `signUrlTemplate`) so Executor injects your relying party and authority settings into the async `defineApp` factory on every cold isolate. Because the slot uses `.many()`, unlinked installs still run out of the box against the `localhost` demo defaults.
2. **SQLite-backed operations (`mandate.{getConfig,verify,requestAuthority,configure}`)**: Each handler hydrates persisted config from SQLite `mandate_config` via `ctx.sql`, falling back to the linked `mandateAuthority` app account and then defaults when no row has been persisted.

## Local Verification Against `executor serve`

From the repository root:

```bash
bun run test:executor-e2e
```

This spawns an isolated local `executor serve` instance alongside an in-process Tier 2 Mandate Authority, bundles and deploys `examples/executor-app` (including `migrations/` and `ui/`), and verifies autonomous execution, bounds denial + `sign_url`, tamper rejection, and MCP gateway enforcement end-to-end.
