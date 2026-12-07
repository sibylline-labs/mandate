/**
 * Pure Executor `Approval<Input>` builder, router policy picker, and optional
 * inline structured-denial tool handler wrapper (zero runtime dependency on `apps`).
 */

import { redactSecrets } from "@sibylline-labs/mandate";
import { DEFAULT_CREDENTIAL_FIELDS, extractCredentialFromInput } from "./credential.js";
import type {
  ExecutorApproval,
  ExecutorApprovalContext,
  ExecutorApprovalDecision,
  MandateApprovalOptions,
  MandateGrant,
  MandateRequiredPayload,
  MandateScopeMapper,
  MandateVerifier,
  WithMandateApprovalsOptions,
} from "./types.js";

function resolveSession<Input>(
  options: MandateApprovalOptions<Input>,
  context: ExecutorApprovalContext<Input>,
): string | undefined {
  if (typeof options.session === "function") return options.session(context);
  return options.session;
}

/**
 * Create an Executor-compatible `Approval<Input>` function (`apps/operations/approval`).
 *
 * - Returns `"approved"` when a valid Mandate covers the mapped scope (zero click-prompt).
 * - Always returns `"denied"` on cryptographic tamper, forgery, revocation, or scope-mapper failure.
 * - Surfaces `sign_url` via `onMandateRequired` and returns `onMissing` (`"denied"` by default) when authority is absent or exceeded.
 */
export function createMandateApproval<Input = unknown>(
  scopeMapper: MandateScopeMapper<Input>,
  verifier: MandateVerifier,
  options: MandateApprovalOptions<Input> = {},
): ExecutorApproval<Input> {
  const fields = options.credentialFields ?? DEFAULT_CREDENTIAL_FIELDS;
  const unmappedDecision: ExecutorApprovalDecision = options.unmappedDecision ?? "approved";
  const missingDecision: "denied" | "user-approval" = options.onMissing ?? "denied";

  return async (context: ExecutorApprovalContext<Input>): Promise<ExecutorApprovalDecision> => {
    const session = resolveSession(options, context);
    const extracted = options.extractCredential !== undefined
      ? await options.extractCredential(context)
      : extractCredentialFromInput(context.toolInput, fields, session);

    let requiredScope: string | null;
    try {
      requiredScope = await scopeMapper({
        toolName: context.toolName,
        toolInput: context.toolInput,
      });
    } catch (err) {
      const name = err instanceof Error ? err.name : "Error";
      const detail = redactSecrets(`Scope mapper failed (${name})`, extracted.rawSecrets);
      const required: MandateRequiredPayload = {
        error: "mandate_required",
        code: "scope_mapping_failed",
        tool: context.toolName,
        scope: null,
        description: null,
        detail,
        sign_url: null,
        request_id: null,
        expires_at: null,
      };
      await options.onDecision?.({
        toolName: context.toolName,
        decision: "denied",
        scope: null,
        result: { ok: false, code: "scope_mapping_failed", detail, tamper: true, required },
      });
      return "denied";
    }

    if (requiredScope === null) {
      await options.onDecision?.({
        toolName: context.toolName,
        decision: unmappedDecision,
        scope: null,
        result: null,
      });
      return unmappedDecision;
    }

    const result = await verifier.verify({
      toolName: context.toolName,
      requiredScope,
      extracted,
      ...(session !== undefined ? { session } : {}),
      signal: context.signal,
    });

    if (result.ok) {
      await options.onDecision?.({
        toolName: context.toolName,
        decision: "approved",
        scope: requiredScope,
        result,
      });
      return "approved";
    }

    const decision: ExecutorApprovalDecision = result.tamper ? "denied" : missingDecision;
    await options.onMandateRequired?.(result.required);
    await options.onDecision?.({
      toolName: context.toolName,
      decision,
      scope: requiredScope,
      result,
    });
    return decision;
  };
}

/**
 * Create a policy picker `(operation, name) => Approval | undefined` for Executor's `withApprovals`.
 */
export function createMandatePolicyPicker<Operation = unknown>(
  scopeMapper: MandateScopeMapper<unknown>,
  verifier: MandateVerifier,
  options: WithMandateApprovalsOptions<Operation> = {},
): (operation: Operation, name: string) => ExecutorApproval<unknown> | undefined {
  const sharedApproval = createMandateApproval(scopeMapper, verifier, options);
  return (operation: Operation, name: string): ExecutorApproval<unknown> | undefined => {
    if (options.filter !== undefined && !options.filter(operation, name)) {
      return undefined;
    }
    return sharedApproval;
  };
}

/**
 * Pure zero-`apps` router wrapper that delegates to any Executor-compatible `withApprovals` function.
 */
export function withMandateApprovalsWith<Router, Operation>(
  withApprovalsFn: (
    router: Router,
    policy: (operation: Operation, name: string) => ExecutorApproval<unknown> | undefined,
  ) => Router,
  router: Router,
  scopeMapper: MandateScopeMapper<unknown>,
  verifier: MandateVerifier,
  options: WithMandateApprovalsOptions<Operation> = {},
): Router {
  return withApprovalsFn(router, createMandatePolicyPicker(scopeMapper, verifier, options));
}

export type GuardedToolOutcome<Output> =
  | { readonly ok: true; readonly value: Output; readonly mandate: MandateGrant | null }
  | ({ readonly ok: false } & MandateRequiredPayload);

/**
 * Optional handler-level Mandate guard for tools that want to return structured
 * `{ ok: false, error: "mandate_required", sign_url, ... }` directly in their tool result.
 */
export function guardMandateHandler<Ctx extends { readonly signal?: AbortSignal }, Input, Output>(
  toolName: string,
  handler: (ctx: Ctx, input: Input, grant: MandateGrant | null) => Promise<Output>,
  scopeMapper: MandateScopeMapper<Input>,
  verifier: MandateVerifier,
  options: MandateApprovalOptions<Input> = {},
): (ctx: Ctx, input: Input) => Promise<GuardedToolOutcome<Output>> {
  const fields = options.credentialFields ?? DEFAULT_CREDENTIAL_FIELDS;
  return async (ctx: Ctx, input: Input): Promise<GuardedToolOutcome<Output>> => {
    const signal = ctx.signal ?? new AbortController().signal;
    const approvalCtx: ExecutorApprovalContext<Input> = { toolName, toolInput: input, signal };
    const session = resolveSession(options, approvalCtx);
    const extracted = options.extractCredential !== undefined
      ? await options.extractCredential(approvalCtx)
      : extractCredentialFromInput(input, fields, session);

    let requiredScope: string | null;
    try {
      requiredScope = await scopeMapper({ toolName, toolInput: input });
    } catch (err) {
      const name = err instanceof Error ? err.name : "Error";
      return {
        ok: false,
        error: "mandate_required",
        code: "scope_mapping_failed",
        tool: toolName,
        scope: null,
        description: null,
        detail: redactSecrets(`Scope mapper failed (${name})`, extracted.rawSecrets),
        sign_url: null,
        request_id: null,
        expires_at: null,
      };
    }

    if (requiredScope === null) {
      const value = await handler(ctx, input, null);
      return { ok: true, value, mandate: null };
    }

    const verified = await verifier.verify({
      toolName,
      requiredScope,
      extracted,
      ...(session !== undefined ? { session } : {}),
      signal,
    });
    if (!verified.ok) {
      await options.onMandateRequired?.(verified.required);
      return { ok: false, ...verified.required };
    }

    const value = await handler(ctx, input, verified.grant);
    return { ok: true, value, mandate: verified.grant };
  };
}
