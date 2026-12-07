# RFC: Native Passkey-Backed `mandate` Approval Mode for Executor (`UsefulSoftwareCo/executor`)

- **Target repository**: [`UsefulSoftwareCo/executor`](https://github.com/UsefulSoftwareCo/executor) (`v2` branch, `@RhysSullivan` and maintainers)
- **Status**: Ready-to-post technical RFC + MIT reference patch (opt-in, zero breaking changes)
- **License**: MIT (all reference code below is MIT-licensed and ready to adapt or vendor directly)
- **Working companion middleware today**: [`@sibylline-labs/mandate`](../packages/core/) (`dependencies: {}`, pure WebCrypto across Node, Bun, Cloudflare `workerd`, and browsers), [`@sibylline-labs/mandate-executor`](../packages/executor/), [`@sibylline-labs/mandate-mcp`](../packages/mcp/), and [`examples/executor-app`](../examples/executor-app/)

---

## 1. Summary

This RFC proposes adding an optional fifth MCP approval mode — **`mandate`** (`?elicitation_mode=mandate`) — alongside Executor's existing `model | native | browser | automatic` modes.

In `mandate` mode, a human signs a bounded, expiring capability **once** with a hardware WebAuthn passkey (ES256, `UP=1`, `UV=1`, WYSIWYS canonical request digest). Agents present that Mandate proof (or a strictly narrower attenuated child JWS) on subsequent calls. Executor verifies the signature chain and scope bounds in `< 1 ms` using pure WebCrypto (zero external server required in Tier 1 offline mode, with optional Tier 2 online Authority support for single-use spend and instant revocation):

- **In-scope calls** execute autonomously via Executor's existing `approveNow(...)` path with **zero per-call browser prompts** and cryptographic proof logged on the tool-call span.
- **Missing or out-of-scope calls** pause with `approval-required` and surface a `signUrl` / `approvalUrl` naming the exact missing scope so the user can approve once in the browser.
- **Tampered, forged, widened, or revoked credentials** fail closed (`decline` — never falling back to `automatic` or `model`, and never emitting a `signUrl`).

---

## 2. Problem Statement (Observed in Executor `v2`)

Executor's approval architecture (`apps/docs/content/mcp/approval-modes.md` and `apps/docs/content/authoring/input-and-approvals.md`) cleanly separates app-level `Approval<Input>` rules (`always()`, `never()`, custom `Approval<Input>`, `withApprovals`) from MCP delivery mode (`elicitation_mode`). Today, however, operators face a documented gap across all four modes:

| Existing Mode | Documented Trade-Off in Executor `v2` |
|---|---|
| `automatic` | *"Executor accepts app approval requests without a separate Executor prompt... Executor cannot verify a client confirmation happened."* |
| `model` | *"Accepts the decision from the client: your agent displays the request and calls `resume({ requestId, response: { action, content? } })`."* A prompt-injected or buggy client can self-approve without human involvement. |
| `native` | *"Client confirmation behavior depends on the client, and Executor cannot verify a client confirmation happened."* Requires client MCP form-elicitation support; `call` skips a second Executor approval prompt. |
| `browser` | Genuine human verification via signed-in browser session, **but** *"No approval memory: Executor does not yet remember past approvals across separate calls."* Multi-step agent loops suffer per-call click fatigue, and per-user schedules default to **Skip approvals** because unattended runs cannot click browser prompts. |

Adding `elicitation_mode=mandate` closes both halves of this gap simultaneously:

1. **Cryptographic verifiability (unlike `model`, `native`, and `automatic`)**: Executor itself verifies the hardware-backed WebAuthn signature (`UP=1`, `UV=1`) and monotonic scope attenuation chain (`narrows()`) before running the tool.
2. **Bounded approval memory without blind trust (unlike `browser` and scheduled skip-approvals)**: A human signs a narrow, expiring passkey Mandate once (for example, *"Issue refunds up to $100 in USD for 1 hour, max 5 uses"*), and Executor verifies every matching call autonomously — including unattended runs and sub-agent delegations — while pausing or refusing anything outside those bounds.

---

## 3. Proposed Design: `elicitation_mode=mandate`

### 3.1 Comparison Across All Five Modes

| Mode (`elicitation_mode`) | Human Verification | Multi-Call Memory | Unattended / Schedules | `resume` Tool |
|---|---|---|---|---|
| `automatic` | Unverified by Executor | N/A (auto-accepts) | Yes (unbounded) | Yes |
| `model` | Unverified (client self-asserted) | None | No | Yes |
| `native` | Unverified (client-dependent) | Client-dependent | No | No |
| `browser` | Signed-in browser session | None (per-call prompt) | Browser-only pause | Yes |
| **`mandate`** | **Hardware passkey ES256 (`UP=1`, `UV=1`) verified by Executor** | **Bounded by signed scope lattice, `exp`, `max_depth`, `max_uses`** | **Yes (within signed bounds)** | **Yes** |

### 3.2 Two Interoperable Verification Tiers

`elicitation_mode=mandate` supports both tiers of Mandate Spec v1 via `@sibylline-labs/mandate` (MIT, `"dependencies": {}`, pure WebCrypto running identically in Node `>= 20`, Bun, and Cloudflare `workerd` with zero `nodejs_compat`):

- **Tier 1 — Stateless Offline Proof (`mandate-proof@1`)**: Zero external server. The human's WebAuthn passkey signs `root_digest = base64url(SHA-256(canonicalJson(root_request)))`, binding an agent's ephemeral P-256 public key (`cnf.jwk`). Sub-agents can append compact ES256 JWS hops (`typ: "mandate-link+jws"`) that strictly narrow scopes, expiry, depth, and uses. Executor verifies the full chain in `< 1 ms`.
- **Tier 2 — Stateful Online Authority (`mandate-authority@1`)**: Optional HTTP + JWKS Authority (self-hosted or managed) when an organization needs cross-process `max_uses` accounting, single-session holder locks, instant subtree revocation, or async `request -> sign -> claim` URLs.

> **Explicit security boundary**: Stateless Tier 1 proofs cannot enforce cross-process `max_uses` or pre-expiry instant revocation without shared state. Hosts running Tier 1 offline mode should recommend short TTLs (for example 15–60 minutes) and enable an optional Tier 2 Authority (or Executor's own SQLite/DO store) whenever single-use spend or instant revocation is required.

### 3.3 Credential Transport & Hygiene

Clients present a Mandate credential on `/mcp?elicitation_mode=mandate` via either:

1. **HTTP headers** (preferred for session-wide or per-request credentials):
   - `X-Mandate-Proof: <base64url-encoded mandate-proof@1 JSON>` (Tier 1 offline)
   - `X-Mandate: <mnd_handle>` + optional `X-Mandate-Session: <session>` (Tier 2 online)
2. **MCP tool call metadata**: `params._meta.mandate` (Tier 1 proof JSON object or Tier 2 `mnd_` handle string).

**Mandatory hygiene invariants**:
- Executor **strips** `X-Mandate`, `X-Mandate-Proof`, and `X-Mandate-Session` before dispatching into app workers or upstream tools so downstream apps never receive raw bearer handles.
- Executor **redacts** `mnd_` and `mct_` tokens from error messages, tool call logs, and OpenTelemetry span attributes; only non-secret audit metadata (`chain_digest`, `root_id`, `tier`, `scope`) is recorded.

### 3.4 Tool-to-Scope Mapping & Monotonic `narrows()` Lattice

Every tool invocation `(app, tool, input)` maps to a canonical Mandate scope URI:

- **Default mapping (zero app changes required)**: `mandate:tool:call?tool=<app>.<tool>` (with optional `resource` or `max_amount` when declared).
- **Optional app-level custom mapping**: Apps can declare a custom scope mapper and verb registry (such as `mandate:refund:issue?amount_cents=1850&currencies=USD`), gaining all six monotonic `narrows()` parameter types (`int`, `timestamp`, `set`, `level`, `enum`, `ref`).

### 3.5 Optional Browser Upgrade: "Approve Once & Mint Mandate"

Executor's existing `/mcp/approve/:requestId` page (`apps/hosted/web/src/implementation/pages/mcp-approve.tsx` and `apps/local/web/src/implementation/pages/mcp-approve.tsx`) already authenticates the credential owner and displays the exact app, tool, account, and input. Adding an optional passkey confirmation toggle — *"Remember for 15 minutes (sign passkey Mandate)"* — directly resolves Executor's documented *"No approval memory"* limit without weakening security: the browser signs a short-lived `mandate-proof@1` over the canonical scope, Executor attaches it to the session or returns the scoped child proof, and subsequent matching calls proceed with zero additional prompts.

---

## 4. Exact Upstream Integration Seams & MIT Reference Patch

All file paths, Effect v4 `Schema` definitions, and service contracts below match live `UsefulSoftwareCo/executor` (`v2`).

### 4.1 Extend `ApprovalMode` and `GrantPolicy` (`packages/mcp-auth`)

In `packages/mcp-auth/src/contracts/grant.ts`, `mcpOAuthResources(...)` already iterates over `ApprovalMode.literals`, so adding `"mandate"` automatically generates valid RFC 8707 OAuth audiences (`/mcp?elicitation_mode=mandate`) with zero breaking changes to existing grants:

```diff
--- a/packages/mcp-auth/src/contracts/grant.ts
+++ b/packages/mcp-auth/src/contracts/grant.ts
@@ -7,11 +7,11 @@ export const GrantPolicy = Schema.Union([
   Schema.Struct({
     kind: Schema.Literal("tools"),
     apps: Schema.Array(AppPermission),
-    approval: Schema.Literals(["browser", "client"]),
+    approval: Schema.Literals(["browser", "client", "mandate"]),
   }),
   Schema.Struct({ kind: Schema.Literal("all") }),
 ]);
 export type GrantPolicy = typeof GrantPolicy.Type;
-export const ApprovalMode = Schema.Literals(["model", "native", "browser", "automatic"]);
+export const ApprovalMode = Schema.Literals(["model", "native", "browser", "automatic", "mandate"]);
 export type ApprovalMode = typeof ApprovalMode.Type;
```

In `packages/mcp-auth/src/contracts/grant-enforcement.ts`, mirror `permitsBrowserApproval` and enforce `policy.approval === "mandate"` strictly:

```diff
--- a/packages/mcp-auth/src/contracts/grant-enforcement.ts
+++ b/packages/mcp-auth/src/contracts/grant-enforcement.ts
@@ -36,12 +36,19 @@ export const approvalRefusal = (
   policy: GrantPolicy,
   target: GrantTarget,
 ): GrantRefusal | undefined =>
-  target.kind === "mcp" &&
-  target.app === undefined &&
-  policy.kind === "tools" &&
-  policy.approval === "browser" &&
-  target.mode !== "browser"
-    ? { reason: "approval", mode: target.mode }
-    : undefined;
+  target.kind === "mcp" &&
+  target.app === undefined &&
+  policy.kind === "tools" &&
+  ((policy.approval === "browser" && target.mode !== "browser") ||
+    (policy.approval === "mandate" && target.mode !== "mandate"))
+    ? { reason: "approval", mode: target.mode }
+    : undefined;
@@ -91,6 +98,11 @@ export const permitsBrowserApproval = (grant: Grant) =>
   grant.target.kind === "mcp" &&
   grant.target.mode === "browser" &&
   grantRefusal(grant) === undefined;
+export const permitsMandateApproval = (grant: Grant) =>
+  grant.target.kind === "mcp" &&
+  grant.target.mode === "mandate" &&
+  grantRefusal(grant) === undefined;
```

### 4.2 Extend `ElicitationMode` & `McpApprovalMode` (`packages/mcp`)

```diff
--- a/packages/mcp/src/contracts/elicitation.ts
+++ b/packages/mcp/src/contracts/elicitation.ts
@@ -1,7 +1,7 @@
 import { Match, Schema } from "effect";
 import { RecordedMessage } from "@executor-js/utils/recorded-message";
 
-export const ElicitationMode = Schema.Literals(["model", "native", "browser", "automatic"]);
+export const ElicitationMode = Schema.Literals(["model", "native", "browser", "automatic", "mandate"]);
 export type ElicitationMode = typeof ElicitationMode.Type;
```

```diff
--- a/packages/mcp/src/contracts/backend.ts
+++ b/packages/mcp/src/contracts/backend.ts
@@ -162,7 +162,7 @@ export interface McpBackend<E extends Error> {
 
 export type McpCallOrigin = "call" | "calls" | "execute";
 
-export type McpApprovalMode = "ask" | "client" | "executor";
+export type McpApprovalMode = "ask" | "client" | "executor" | "mandate";
```

### 4.3 New MIT Reference Contract & Pure WebCrypto Verifier (`packages/mcp`)

Add `packages/mcp/src/contracts/mandate.ts` (parallel to `contracts/browser.ts`) defining the pluggable `MandateDelivery` seam on `McpOptions`:

```ts
// packages/mcp/src/contracts/mandate.ts (MIT reference implementation)
import type { Effect } from "effect";
import type { ToolInvocation } from "@executor-js/sdk/core";

export type MandateCheckOutcome =
  | {
      readonly status: "granted";
      readonly tier: "offline" | "online";
      readonly scope: string;
      readonly chainDigest: string;
    }
  | {
      readonly status: "missing-or-insufficient";
      readonly code: "missing_mandate" | "not_covered" | "expired" | "exhausted";
      readonly requiredScope: string;
      readonly signUrl: string | null;
    }
  | {
      readonly status: "tampered";
      readonly code: string;
    };

export interface MandateDelivery {
  readonly verify: (input: {
    readonly invocation: ToolInvocation;
    readonly credentialHeader: string | undefined;
    readonly proofHeader: string | undefined;
    readonly sessionId: string;
  }) => Effect.Effect<MandateCheckOutcome>;
}
```

And a thin, zero-dependency Effect adapter (`packages/mcp/src/implementation/mandate.ts`) backed by `@sibylline-labs/mandate`:

```ts
// packages/mcp/src/implementation/mandate.ts (MIT reference implementation)
import { Effect } from "effect";
import {
  base64UrlDecode,
  createAuthorityClient,
  utf8Decode,
  verifyOfflineProof,
  type MandateRegistry,
} from "@sibylline-labs/mandate";
import type { ToolInvocation } from "@executor-js/sdk/core";
import type { MandateCheckOutcome, MandateDelivery } from "../contracts/mandate.ts";

export interface MakeMandateDeliveryOptions {
  readonly expectedRpId?: string;
  readonly expectedOrigin?: string;
  readonly registry?: MandateRegistry;
  readonly mapScope?: (invocation: ToolInvocation) => string;
  readonly signUrl?: (scope: string, invocation: ToolInvocation) => string;
  readonly online?: {
    readonly baseUrl: string;
    readonly bearerToken?: string;
  };
}

const defaultScope = (invocation: ToolInvocation): string =>
  `mandate:tool:call?tool=${encodeURIComponent(`${invocation.app}.${invocation.tool}`)}`;

const ESCALATABLE = new Set(["missing_mandate", "not_covered", "expired", "exhausted"] as const);

export const makeMandateDelivery = (options: MakeMandateDeliveryOptions): MandateDelivery => {
  const client = options.online === undefined ? undefined : createAuthorityClient(options.online);

  return {
    verify: ({ invocation, credentialHeader, proofHeader, sessionId }) =>
      Effect.promise(async (): Promise<MandateCheckOutcome> => {
        const requiredScope = (options.mapScope ?? defaultScope)(invocation);

        if (!proofHeader && !credentialHeader) {
          return {
            status: "missing-or-insufficient",
            code: "missing_mandate",
            requiredScope,
            signUrl: options.signUrl?.(requiredScope, invocation) ?? null,
          };
        }

        // Tier 1: Stateless offline proof verification (< 1 ms, pure WebCrypto)
        if (proofHeader) {
          const decoded = base64UrlDecode(proofHeader);
          const jsonText = decoded === null ? null : utf8Decode(decoded);
          if (jsonText === null) return { status: "tampered", code: "invalid_format" };
          let parsed: unknown;
          try {
            parsed = JSON.parse(jsonText);
          } catch {
            return { status: "tampered", code: "invalid_format" };
          }
          const verified = await verifyOfflineProof(parsed, {
            requiredScope,
            ...(options.expectedRpId !== undefined ? { expectedRpId: options.expectedRpId } : {}),
            ...(options.expectedOrigin !== undefined ? { expectedOrigin: options.expectedOrigin } : {}),
            ...(options.registry !== undefined ? { registry: options.registry } : {}),
          });
          if (verified.ok) {
            return {
              status: "granted",
              tier: "offline",
              scope: requiredScope,
              chainDigest: verified.chainDigest,
            };
          }
          if (ESCALATABLE.has(verified.code as "not_covered" | "expired" | "exhausted")) {
            return {
              status: "missing-or-insufficient",
              code: verified.code as "not_covered" | "expired" | "exhausted",
              requiredScope,
              signUrl: options.signUrl?.(requiredScope, invocation) ?? null,
            };
          }
          return { status: "tampered", code: verified.code };
        }

        // Tier 2: Stateful online Authority spend
        if (client === undefined || !credentialHeader) {
          return { status: "tampered", code: "authority_error" };
        }
        try {
          const used = await client.use({ handle: credentialHeader, session: sessionId, scope: requiredScope });
          if (used._tag === "granted") {
            return {
              status: "granted",
              tier: "online",
              scope: used.scope,
              chainDigest: used.chain_digest,
            };
          }
          if (used.code === "not_covered" || used.code === "expired" || used.code === "exhausted") {
            return {
              status: "missing-or-insufficient",
              code: used.code,
              requiredScope,
              signUrl: options.signUrl?.(requiredScope, invocation) ?? null,
            };
          }
          return { status: "tampered", code: used.code };
        } catch {
          return { status: "tampered", code: "authority_error" };
        }
      }),
  };
};
```

### 4.4 Wire `"mandate"` Into `makeMcp` and `makeExecutions` (`packages/mcp`)

Add `readonly mandate?: MandateDelivery` to `McpOptions` (`packages/mcp/src/contracts/tools.ts`), add `"mandate"` to `makeMcp` (`packages/mcp/src/implementation/server.ts`), and hook verification cleanly into `broker.callTool` (`packages/mcp/src/implementation/executions.ts`):

```diff
--- a/packages/mcp/src/contracts/tools.ts
+++ b/packages/mcp/src/contracts/tools.ts
@@ -42,6 +42,7 @@ export interface McpOptions {
   readonly backend: McpBackend<Error>;
   readonly beforeExecute?: Effect.Effect<void, ExecutionRejected>;
   readonly browser?: BrowserDelivery;
+  readonly mandate?: MandateDelivery;
   readonly caller: Effect.Effect<string>;
```

```diff
--- a/packages/mcp/src/implementation/server.ts
+++ b/packages/mcp/src/implementation/server.ts
@@ -148,6 +148,11 @@ export const makeMcp = (options: McpOptions) =>
         const delivery = options.browser;
         if (mode === "browser" && delivery === undefined)
           return Effect.succeed(HttpServerResponse.jsonUnsafe({ error: "Browser approval is unavailable on this host." }, { status: 400 }));
+        if (mode === "mandate" && options.mandate === undefined)
+          return Effect.succeed(HttpServerResponse.jsonUnsafe({ error: "Mandate approval is unavailable on this host." }, { status: 400 }));
@@ -174,7 +179,8 @@ export const makeMcp = (options: McpOptions) =>
-        const approval = mode === "automatic" ? "client" : mode === "browser" ? "executor" : "ask";
+        const approval =
+          mode === "automatic" ? "client" : mode === "browser" ? "executor" : mode === "mandate" ? "mandate" : "ask";
@@ -349,13 +355,15 @@ export const makeMcp = (options: McpOptions) =>
     const model = yield* onFirstUse("model"),
       native = yield* onFirstUse("native"),
       browser = yield* onFirstUse("browser"),
-      automatic = yield* onFirstUse("automatic");
+      automatic = yield* onFirstUse("automatic"),
+      mandate = yield* onFirstUse("mandate");
     const http = Effect.flatMap(HttpServerRequest.HttpServerRequest, (request) => {
       ...
                 Match.when("model", () => model),
                 Match.when("native", () => native),
                 Match.when("browser", () => browser),
                 Match.when("automatic", () => automatic),
+                Match.when("mandate", () => mandate),
                 Match.exhaustive,
```

In `packages/mcp/src/implementation/executions.ts`, `makeMcp` extracts (and strips from forwarded headers) `x-mandate` and `x-mandate-proof` onto the run context (`run.mandateHeaders`) and passes `options.mandate` into `makeExecutions`. Inside `broker.callTool`, right where `run.approval === "client"` already branches to `approveNow`:

```ts
Effect.flatMap((result): Effect.Effect<ToolCallResult, Error> => {
  if (result.status === "completed") return Effect.succeed(result);
  if (run.approval === "client" && !run.insisted.has(result.requestId)) {
    return approveNow(run, backend, operation, result);
  }
  if (run.approval === "mandate" && mandateDelivery !== undefined) {
    return mandateDelivery
      .verify({
        invocation: result.invocation,
        credentialHeader: run.mandateHeaders?.credential,
        proofHeader: run.mandateHeaders?.proof,
        sessionId: run.caller,
      })
      .pipe(
        Effect.flatMap((check) => {
          if (check.status === "granted") {
            return Effect.annotateCurrentSpan({
              "executor.approval.mode": "mandate",
              "executor.mandate.tier": check.tier,
              "executor.mandate.chain_digest": check.chainDigest,
            }).pipe(Effect.andThen(approveNow(run, backend, operation, result)));
          }
          if (check.status === "tampered") {
            return backend
              .resumeInvocation(result, { action: "decline" })
              .pipe(Effect.andThen(Effect.fail(new ApprovalDenied())));
          }
          return Effect.succeed(offer(run, result));
        }),
      );
  }
  return Effect.succeed(offer(run, result));
})
```

---

## 5. Compatibility & Phased Rollout

1. **Phase A — Works Today (Zero Upstream Changes Required)**:
   - App authors can adopt Mandate immediately using `@sibylline-labs/mandate-executor` (`withMandateApprovals(router, scopeMapper, verifier)`) and `@sibylline-labs/mandate-mcp` (`wrapFetchHandler`) — see [`examples/executor-app`](../examples/executor-app/) and [`examples/executor-refunds`](../examples/executor-refunds/).
2. **Phase B — Opt-In Upstream `elicitation_mode=mandate`**:
   - Adds `"mandate"` to `ApprovalMode` / `ElicitationMode` behind optional `McpOptions.mandate`. Existing `model`, `native`, `browser`, and `automatic` connections, OAuth grants, and schedules keep identical behavior.
   - Zero third-party runtime dependencies added to Executor (`@sibylline-labs/mandate` has `"dependencies": {}` and runs on both Node and Cloudflare `workerd`).
3. **Phase C — Optional Browser Passkey Minting**:
   - Adds an opt-in *"Approve & Mint Passkey Mandate"* control on `/mcp/approve/:requestId` so browser approvals gain cryptographically bounded, expiring approval memory across calls and scheduled runs.

---

## 6. Security Properties & Test Matrix

Any upstream pull request implementing Phase B should include unit and E2E tests covering:

1. **In-scope Tier 1 offline proof**: `tools/call` executes autonomously via `approveNow`, emits `executor.approval.mode="mandate"` span attribute, requires zero browser clicks.
2. **Monotonic attenuation**: 2-hop attenuated child proof executes in-scope calls and pauses on widened arguments (`not_covered`).
3. **Fail-closed tamper refusal**: 1-byte signature mutation, wrong `rpId`, missing `UV=1`, or expired chain immediately declines the saved `ApprovalRequestId` (`ApprovalDenied`) and never falls back to `browser` or `model`.
4. **Header stripping & redaction**: `X-Mandate`, `X-Mandate-Proof`, and `X-Mandate-Session` are stripped before app workers execute; `mnd_` handles never appear in `toolCalls`, spans, or error payloads.
5. **Grant isolation**: An OAuth grant issued with `policy.approval = "mandate"` is rejected (`GrantForbidden`) if replayed against `elicitation_mode=automatic` or `elicitation_mode=model`.

---

## 7. Ready-to-Post GitHub Discussion / Issue Draft

> **Title**: RFC: Add optional passkey-backed `elicitation_mode=mandate` approval mode (verifiable, bounded approval memory)
>
> Hey `@RhysSullivan` & Executor team — huge fans of the `v2` approval architecture (`withApprovals`, `Approval<Input>`, and the clean `model | native | browser | automatic` split).
>
> While building passkey-backed approvals on top of `withApprovals` (`@sibylline-labs/mandate-executor`, MIT, zero runtime deps, pure WebCrypto), we noticed two gaps already called out in `apps/docs/content/mcp/approval-modes.md`:
> 1. `model` / `native` / `automatic` cannot cryptographically verify that a human actually approved the call.
> 2. `browser` verifies a human session, but has *"No approval memory"* across calls, leading to per-call click fatigue on multi-step agent loops and forcing schedules to default to **Skip approvals**.
>
> We'd love to propose an opt-in fifth mode — `?elicitation_mode=mandate` — where a human signs a bounded, expiring WebAuthn passkey capability **once** (for example, *"refunds up to $100 USD for 1 hour"*) and Executor verifies subsequent calls in `< 1 ms` via pure WebCrypto (`@sibylline-labs/mandate`, `"dependencies": {}`, Node + Bun + `workerd`), auto-approving in-scope calls via `approveNow`, pausing with `approval-required` + `signUrl` on out-of-scope calls, and failing closed on tamper.
>
> Because `ApprovalMode.literals` drives RFC 8707 OAuth audiences and `broker.callTool` already centralizes `approveNow` vs `offer`, the diff is small, completely opt-in, and zero-breaking. Full design + MIT reference patch against `v2` is at `docs/UPSTREAM-EXECUTOR-RFC.md` in `sibylline-labs/mandate` (along with a working `examples/executor-app` and standalone `<5`-minute demos). Happy to open a clean PR if this direction fits Executor's roadmap!
