/**
 * Direct Executor `apps` framework adapter (`withApprovals` & `withApproval`).
 *
 * Uses the host app's single `apps` peer instance so private framework router/operation
 * symbols match seamlessly across static and dynamic routers.
 */

import {
  withApproval,
  withApprovals,
  type Approved,
  type Operation,
  type OperationDeclaration,
  type RouterDeclaration,
} from "apps";
import type { Approval } from "apps/operations/approval";
import { createMandateApproval, createMandatePolicyPicker } from "./approval.js";
import type {
  MandateApprovalOptions,
  MandateScopeMapper,
  MandateVerifier,
  WithMandateApprovalsOptions,
} from "./types.js";

/**
 * Drop-in Mandate approval middleware over Executor's `withApprovals(router, picker)`.
 *
 * Applies cryptographic Mandate verification to every operation in a static or dynamic
 * Executor router (or the subset matched by `options.filter`).
 */
export function withMandateApprovals<Query, Mutation>(
  source: RouterDeclaration<Query, Mutation>,
  scopeMapper: MandateScopeMapper<unknown>,
  verifier: MandateVerifier,
  options: WithMandateApprovalsOptions<OperationDeclaration<"query" | "mutation", never>> = {},
): RouterDeclaration<Query, Mutation> {
  const picker = createMandatePolicyPicker<OperationDeclaration<"query" | "mutation", never>>(
    scopeMapper,
    verifier,
    options,
  );
  return withApprovals(source, (operation, name): Approval | undefined => picker(operation, name));
}

/**
 * Drop-in Mandate approval wrapper over Executor's `withApproval(operation, policy)`
 * for a single query or mutation.
 */
export function withMandateApproval<Input, Output, Kind extends "query" | "mutation", Context>(
  operation: Operation<Input, Output, Kind, Context>,
  scopeMapper: MandateScopeMapper<Input>,
  verifier: MandateVerifier,
  options: MandateApprovalOptions<Input> = {},
): Operation<Input, Output, Kind, Context> & Approved {
  const approval: Approval<Input> = createMandateApproval<Input>(scopeMapper, verifier, options);
  return withApproval(operation, approval);
}
