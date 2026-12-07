/**
 * Shared Executor `apps` schemas for server operations and the React browser UI.
 */

import { array, boolean, number, object, string } from "apps";

export const RefundRecord = object({
  id: string(),
  orderId: string(),
  amountCents: number(),
  currency: string(),
  reason: string(),
  mandateTier: string(),
  chainDigest: string().optional(),
  createdAt: number(),
});

export const MergeRecord = object({
  id: string(),
  repo: string(),
  prNumber: number(),
  branch: string(),
  labels: array(string()),
  mandateTier: string(),
  chainDigest: string().optional(),
  createdAt: number(),
});

export const DecisionRecord = object({
  id: string(),
  toolName: string(),
  decision: string(),
  tier: string().optional(),
  code: string().optional(),
  scope: string().optional(),
  description: string().optional(),
  signUrl: string().optional(),
  requestId: string().optional(),
  detail: string(),
  createdAt: number(),
});

export const ConfigRecord = object({
  authorityUrl: string().optional(),
  expectedRpId: string(),
  expectedOrigin: string().optional(),
  allowInsecureHttp: boolean(),
  defaultSession: string(),
  signUrlTemplate: string().optional(),
  updatedAt: number(),
});

export const ScopeSummary = object({
  scope: string(),
  description: string().optional(),
});

export const InspectSummary = object({
  validShape: boolean(),
  error: string().optional(),
  rpId: string().optional(),
  principal: string().optional(),
  exp: number().optional(),
  maxDepth: number().optional(),
  maxUses: number().optional(),
  linkCount: number(),
  scopes: array(ScopeSummary),
});

export const VerifySummary = object({
  ok: boolean(),
  code: string().optional(),
  detail: string(),
  coveredBy: string().optional(),
  rootDigest: string().optional(),
  chainDigest: string().optional(),
  leafMaxUses: number().optional(),
  description: string().optional(),
});

export const SignPromptResult = object({
  scope: string(),
  description: string().optional(),
  signUrl: string().optional(),
  requestId: string().optional(),
  expiresAt: number().optional(),
});
