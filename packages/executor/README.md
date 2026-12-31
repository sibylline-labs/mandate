# @sibylline-labs/mandate-executor

Drop-in **Mandate Spec v1** approval middleware for [Executor](https://executor.sh) (`withApprovals` and `Approval<Input>` from `apps` / `apps/operations/approval`).

Replaces per-call approval click-fatigue and schedule skip-approval blind trust with cryptographic, passkey-backed, monotonically attenuating authority:

- **In-bounds autonomous execution**: tool calls covered by a valid Tier 1 offline `mandate-proof@1` bundle or Tier 2 online `mnd_` Mandate return `"approved"` and execute with zero browser click-prompts.
- **Fail-closed tamper rejection**: forged signatures, missing UV/UP, widened bounds, revoked handles, or malformed credentials always return `"denied"` and never trigger signing prompts.
- **Shared delegation budgets**: each offline call is charged to the `max_uses` of every hop in its chain, so sub-agents cannot exceed the mandate they were delegated from. Counters live in one verifier instance, bounded by `offline.maxLocalUseEntries` (default 10,000); a full verifier refuses with `offline_use_capacity`.
- **Actionable `sign_url` escalation**: calls without authority or exceeding bounds (`int`, `set`, `ref`, `max_uses`, `exp`) request or build a `sign_url` and report structured `mandate_required` details via `onMandateRequired` or `guardMandateHandler`.
- **Zero third-party runtime dependencies** (`"dependencies": {}`; single-instance peer dependencies `@sibylline-labs/mandate` and optional `apps`).

## Quickstart

```ts
import { defineApp, mutation, number, object, router, string } from "apps";
import { createMandateVerifier, withMandateApprovals } from "@sibylline-labs/mandate-executor";

const verifier = createMandateVerifier({
  offline: { expectedRpId: "example.com", enrolledRootKeys },
  signUrl: ({ scope }) => `https://signer.example.com/sign?scope=${encodeURIComponent(scope)}`,
});

const baseTools = router({
  issueRefund: mutation(
    {
      description: "Issue a customer refund",
      input: object({ orderId: string(), amountCents: number(), _mandate: string().optional() }),
      output: object({ refunded: number() }),
    },
    async (_ctx, { amountCents }) => ({ refunded: amountCents }),
  ),
});

export default defineApp(
  {},
  {
    tools: withMandateApprovals(
      baseTools,
      ({ toolName, toolInput }) => {
        if (toolName !== "issueRefund") return null;
        const { amountCents } = toolInput as { amountCents: number };
        return `mandate:tool:call?max_amount=${amountCents}&tool=issueRefund`;
      },
      verifier,
    ),
  },
);
```

`offline.enrolledRootKeys` lists the P-256 public JWKs of the passkeys your users enrolled, or is a function that looks them up per root. A root signed by any other key is refused with `root_key_not_enrolled` and charges no use. **With no keys configured, every offline proof is refused.** `offline.allowUnenrolledRoot: true` accepts any passkey instead, so anyone who can call a tool can grant themselves any scope: use it only for demos. Versions up to 0.4 accepted any passkey, so set `enrolledRootKeys` when you upgrade.

## Durable Configuration on Serverless / `workerd` Cold Isolates

On hosted Executor (`workerd`), isolates recycle between requests and discard module-level state. Because Executor's `ApprovalContext` (`{ toolName, toolInput, signal }`) does not expose `ctx.sql`, an app that wraps tools with `withMandateApprovals` should source mutable verifier configuration either statically or from an Executor `app` account injected into an async `defineApp(requirements, async (ctx) => ...)` factory.

Using `defineProvider(...).many()` with `plain()` fields in `app.accounts` makes the configuration durable on every cold isolate while still allowing zero-account installs to fall back to defaults:

```ts
import { defineApp, defineProvider, object, plain, secrets, string } from "apps";
import { createMandateVerifier, withMandateApprovals } from "@sibylline-labs/mandate-executor";

const mandateAuthorityProvider = defineProvider({
  name: "Mandate Authority",
  auth: {
    config: secrets({
      label: "Mandate Relying Party & Authority",
      fields: object({
        expectedRpId: plain(string({ minLength: 1 })),
        expectedOrigin: plain(string().optional()),
        authorityUrl: plain(string().optional()),
        signUrlTemplate: plain(string().optional()),
        enrolledRootKeys: plain(string({ minLength: 2 })), // JSON list of public JWKs
      }),
    }),
  },
});

const requirements = {
  app: { accounts: { mandateAuthority: mandateAuthorityProvider.many() } },
} as const;

export default defineApp(requirements, async (ctx) => {
  const linked = ctx.app.accounts.mandateAuthority[0]?.fields;
  const verifier = createMandateVerifier({
    offline: {
      expectedRpId: linked?.expectedRpId ?? "localhost",
      ...(linked?.expectedOrigin ? { expectedOrigin: linked.expectedOrigin } : {}),
      enrolledRootKeys: linked ? JSON.parse(linked.enrolledRootKeys) : [],
    },
    ...(linked?.authorityUrl
      ? { online: { client: { baseUrl: linked.authorityUrl }, requestOnDenied: true } }
      : {}),
    ...(linked?.signUrlTemplate
      ? { signUrl: ({ scope }) => linked.signUrlTemplate!.replace("{scope}", encodeURIComponent(scope)) }
      : {}),
  });

  return {
    tools: withMandateApprovals(baseTools, scopeMapper, verifier),
  };
});
```

If your app also exposes configuration or verification handlers that receive `ctx.sql`, hydrate persisted rows from SQLite in each handler (falling back to `ctx.app.accounts` and defaults) and avoid rebuilding an in-isolate verifier when settings are unchanged so in-memory offline `max_uses` tracking stays intact across warm invocations. See [`examples/executor-app`](../../examples/executor-app/) for a complete worked implementation.

Import `@sibylline-labs/mandate-executor/core` for pure WebCrypto/Fetch environments where `apps` is not installed.

Full specification and worked Executor app: https://github.com/sibylline-labs/mandate
