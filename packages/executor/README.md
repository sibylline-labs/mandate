# @sibylline-labs/mandate-executor

Drop-in **Mandate Spec v1** approval middleware for [Executor](https://executor.sh) (`withApprovals` and `Approval<Input>` from `apps` / `apps/operations/approval`).

Replaces per-call approval click-fatigue and schedule skip-approval blind trust with cryptographic, passkey-backed, monotonically attenuating authority:

- **In-bounds autonomous execution**: tool calls covered by a valid Tier 1 offline `mandate-proof@1` bundle or Tier 2 online `mnd_` Mandate return `"approved"` and execute with zero browser click-prompts.
- **Fail-closed tamper rejection**: forged signatures, missing UV/UP, widened bounds, revoked handles, or malformed credentials always return `"denied"` and never trigger signing prompts.
- **Actionable `sign_url` escalation**: calls without authority or exceeding bounds (`int`, `set`, `ref`, `max_uses`, `exp`) request or build a `sign_url` and report structured `mandate_required` details via `onMandateRequired` or `guardMandateHandler`.
- **Zero third-party runtime dependencies** (`"dependencies": {}`; single-instance peer dependencies `@sibylline-labs/mandate` and optional `apps`).

## Quickstart

```ts
import { defineApp, mutation, number, object, router, string } from "apps";
import { createMandateVerifier, withMandateApprovals } from "@sibylline-labs/mandate-executor";

const verifier = createMandateVerifier({
  offline: { expectedRpId: "example.com" },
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

Import `@sibylline-labs/mandate-executor/core` for pure WebCrypto/Fetch environments where `apps` is not installed.

Full specification and worked Executor app: https://github.com/sibylline-labs/mandate
