import type { SqlReader } from "apps";
import { redactSecrets } from "@sibylline-labs/mandate";
import type { JsonValue } from "./schema.js";

export type SqlRowBase = Record<string, string | number | null | ArrayBuffer>;

export interface ActiveMandateRow extends SqlRowBase {
  id: string;
  label: string;
  root_digest: string;
  chain_digest: string;
  scope_summary: string;
  scopes_json: string;
  kind: string;
  proof_json: string;
  buyer_id: string;
  max_cents: number;
  currency: string;
  max_uses: number;
  revoked_at: number | null;
  created_at: number;
}

export interface AuditDecisionRow extends SqlRowBase {
  id: string;
  ts: number;
  tool_name: string;
  scope: string;
  outcome: string;
  code: string | null;
  reason: string;
  amount_cents: number | null;
  currency: string | null;
  upstream_calls: number;
  mandate_digest: string | null;
}

export interface CheckoutRunRow extends SqlRowBase {
  run_id: string;
  rail: string;
  buyer_id: string;
  mandate_digest: string;
  root_digest: string;
  merchant_url: string;
  task: string;
  max_cents: number;
  currency: string;
  status: string;
  order_intent_id: string | null;
  card_id: string | null;
  last_payload_json: string | null;
  updated_at: number;
}

export function logAuditDecision(
  sql: SqlReader,
  entry: {
    readonly toolName: string;
    readonly scope: string;
    readonly outcome: "allowed" | "blocked" | "revoked";
    readonly code?: string;
    readonly reason: string;
    readonly amountCents?: number;
    readonly currency?: string;
    readonly upstreamCalls: number;
    readonly mandateDigest?: string;
  },
): void {
  sql.exec(
    `INSERT INTO audit_decisions (id, ts, tool_name, scope, outcome, code, reason, amount_cents, currency, upstream_calls, mandate_digest)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    `aud_${crypto.randomUUID()}`,
    Math.floor(Date.now() / 1000),
    entry.toolName,
    entry.scope,
    entry.outcome,
    entry.code ?? null,
    redactSecrets(entry.reason),
    entry.amountCents ?? null,
    entry.currency ?? null,
    entry.upstreamCalls,
    entry.mandateDigest ?? null,
  );
}

export interface MandateUsage {
  readonly spentCents: number;
  readonly usesCount: number;
}

export function toMandateDto(row: ActiveMandateRow, usage: MandateUsage) {
  let scopes: string[] = [];
  try {
    const parsed = JSON.parse(row.scopes_json);
    if (Array.isArray(parsed)) scopes = parsed.filter((x): x is string => typeof x === "string");
  } catch {
    scopes = [];
  }
  return {
    id: row.id,
    label: row.label,
    rootDigest: row.root_digest,
    chainDigest: row.chain_digest,
    scopeSummary: row.scope_summary,
    scopes,
    kind: row.kind,
    proofJson: row.proof_json,
    buyerId: row.buyer_id,
    maxCents: row.max_cents,
    currency: row.currency,
    spentCents: usage.spentCents,
    maxUses: row.max_uses,
    usesCount: usage.usesCount,
    ...(row.revoked_at !== null ? { revokedAt: row.revoked_at } : {}),
    createdAt: row.created_at,
  };
}

export function toAuditDto(row: AuditDecisionRow) {
  return {
    id: row.id,
    ts: row.ts,
    toolName: row.tool_name,
    scope: row.scope,
    outcome: row.outcome,
    ...(row.code ? { code: row.code } : {}),
    reason: row.reason,
    ...(row.amount_cents !== null ? { amountCents: row.amount_cents } : {}),
    ...(row.currency ? { currency: row.currency } : {}),
    upstreamCalls: row.upstream_calls,
    ...(row.mandate_digest ? { mandateDigest: row.mandate_digest } : {}),
  };
}

export function toCheckoutRunDto(row: CheckoutRunRow) {
  let lastPayload: JsonValue | undefined = undefined;
  if (row.last_payload_json) {
    try {
      const parsed = JSON.parse(row.last_payload_json) as JsonValue | null;
      if (parsed !== null) lastPayload = parsed;
    } catch {
      lastPayload = undefined;
    }
  }
  return {
    runId: row.run_id,
    rail: row.rail,
    buyerId: row.buyer_id,
    mandateDigest: row.mandate_digest,
    rootDigest: row.root_digest,
    merchantUrl: row.merchant_url,
    task: row.task,
    maxCents: row.max_cents,
    currency: row.currency,
    status: row.status,
    ...(row.order_intent_id ? { orderIntentId: row.order_intent_id } : {}),
    ...(row.card_id ? { cardId: row.card_id } : {}),
    ...(lastPayload !== undefined ? { lastPayload } : {}),
    updatedAt: row.updated_at,
  };
}
