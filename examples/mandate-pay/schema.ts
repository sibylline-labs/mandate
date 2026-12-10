import { array, boolean, json, number, object, string, type Infer } from "apps";

const _jsonSchema = json();
export type JsonValue = Infer<typeof _jsonSchema>;

export const ActiveMandateRecord = object({
  id: string(),
  label: string(),
  rootDigest: string(),
  chainDigest: string(),
  scopeSummary: string(),
  scopes: array(string()),
  kind: string(),
  proofJson: string(),
  buyerId: string(),
  maxCents: number(),
  currency: string(),
  spentCents: number(),
  maxUses: number(),
  usesCount: number(),
  revokedAt: number().optional(),
  createdAt: number(),
});

export const AuditDecisionRecord = object({
  id: string(),
  ts: number(),
  toolName: string(),
  scope: string(),
  outcome: string(),
  code: string().optional(),
  reason: string(),
  amountCents: number().optional(),
  currency: string().optional(),
  upstreamCalls: number(),
  mandateDigest: string().optional(),
});

export const CheckoutRunRecord = object({
  runId: string(),
  rail: string(),
  buyerId: string(),
  mandateDigest: string(),
  rootDigest: string(),
  merchantUrl: string(),
  task: string(),
  maxCents: number(),
  currency: string(),
  status: string(),
  orderIntentId: string().optional(),
  cardId: string().optional(),
  lastPayload: json().optional(),
  updatedAt: number(),
});

export const StatusSummary = object({
  crossmintLinked: boolean(),
  crossmintEnv: string(),
  agentcardLinked: boolean(),
  rpId: string(),
  origin: string(),
  activeBuyerId: string(),
  activeMandates: array(ActiveMandateRecord),
  recentDecisions: array(AuditDecisionRecord),
  checkoutRuns: array(CheckoutRunRecord),
});

export const UiConfigResult = object({
  rpId: string(),
  origin: string(),
  crossmintClientKey: string().optional(),
  crossmintEnv: string(),
  crossmintLinked: boolean(),
  crossmintBuyerJwt: string().optional(),
  crossmintAuthError: string().optional(),
  agentcardLinked: boolean(),
  activeBuyerId: string(),
});

export const StoreProofResult = object({
  ok: boolean(),
  code: string().optional(),
  detail: string(),
  mandate: ActiveMandateRecord.optional(),
});

export const InspectProofResult = object({
  validShape: boolean(),
  error: string().optional(),
  rpId: string().optional(),
  principal: string().optional(),
  exp: number().optional(),
  maxDepth: number().optional(),
  maxUses: number().optional(),
  linkCount: number(),
  scopes: array(
    object({
      scope: string(),
      description: string().optional(),
    }),
  ),
});

export const VerifyProofResult = object({
  ok: boolean(),
  code: string().optional(),
  detail: string(),
  coveredBy: string().optional(),
  description: string().optional(),
  rootDigest: string().optional(),
  chainDigest: string().optional(),
  leafMaxUses: number().optional(),
});

export const RevokeCascadeResult = object({
  ok: boolean(),
  revokedRoots: array(string()),
  revokedMandateCount: number(),
  cascadedResources: array(
    object({
      rail: string(),
      kind: string(),
      resourceId: string(),
      ok: boolean(),
      status: number().optional(),
      detail: string().optional(),
    }),
  ),
});

export const BriefTopicSummary = object({
  id: string(),
  topic: string(),
  title: string(),
  classification: string(),
  createdAt: number(),
});

export const BriefReadResult = object({
  ok: boolean(),
  code: string().optional(),
  detail: string(),
  upstreamCalls: number(),
  coveredBy: string().optional(),
  mandateDigest: string().optional(),
  record: object({
    id: string(),
    topic: string(),
    title: string(),
    classification: string(),
    body: string(),
  }).optional(),
});

export const SimulateAttackResult = object({
  ok: boolean(),
  allBlocked: boolean(),
  cases: array(
    object({
      name: string(),
      code: string(),
      blocked: boolean(),
      upstreamCalls: number(),
      detail: string(),
    }),
  ),
});

export const CrossmintCardSummary = object({
  paymentMethodId: string(),
  type: string().optional(),
  status: string().optional(),
  brand: string().optional(),
  last4: string().optional(),
  pendingCvcRecollection: boolean(),
  raw: json(),
});

export const CrossmintCardsResult = object({
  ok: boolean(),
  buyerId: string(),
  code: string().optional(),
  detail: string().optional(),
  paymentMethods: array(CrossmintCardSummary),
});

export const CheckoutActionResult = object({
  ok: boolean(),
  code: string().optional(),
  detail: string().optional(),
  upstreamCalls: number(),
  runId: string().optional(),
  status: string().optional(),
  stage: string().optional(),
  orderIntentId: string().optional(),
  orderIntent: json().optional(),
  run: json().optional(),
  messages: array(json()).optional(),
});

export const AgentCardResult = object({
  ok: boolean(),
  code: string().optional(),
  detail: string().optional(),
  upstreamCalls: number(),
  data: json().optional(),
});
