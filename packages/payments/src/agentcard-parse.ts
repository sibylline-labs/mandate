/** Pure AgentCard `/api/v2` wire-format parsers and snake_case serializers. */

import type {
  AgentCardApiInfo,
  AgentCardCompanyWallet,
  AgentCardCredentials,
  AgentCardFunding,
  AgentCardSpendingControls,
  AgentCardSpendingControlsInput,
  AgentCardSpendingLimit,
  AgentCardSpendingLimitInterval,
  AgentCardSummary,
  AgentCardTestTransaction,
} from "./agentcard-types.js";
import { isPlainRecord } from "./http-util.js";

const VALID_INTERVALS = new Set<AgentCardSpendingLimitInterval>(["daily", "weekly", "monthly", "yearly"]);

function asStringArray(value: unknown): ReadonlyArray<string> | null | undefined {
  if (value === null) return null;
  if (!Array.isArray(value)) return undefined;
  if (!value.every((item) => typeof item === "string")) return undefined;
  return value;
}

export function asSpendingControls(data: unknown): AgentCardSpendingControls | null {
  if (!isPlainRecord(data)) return null;
  const perAuth = data.per_authorization_cents;
  if (perAuth !== null && typeof perAuth !== "number") return null;
  if (!Array.isArray(data.limits)) return null;
  const limits: Array<AgentCardSpendingLimit> = [];
  for (const raw of data.limits) {
    if (!isPlainRecord(raw) || typeof raw.interval !== "string" || typeof raw.amount_cents !== "number") return null;
    if (!VALID_INTERVALS.has(raw.interval as AgentCardSpendingLimitInterval)) return null;
    limits.push({ interval: raw.interval as AgentCardSpendingLimitInterval, amountCents: raw.amount_cents });
  }
  const allowedMccs = asStringArray(data.allowed_mccs);
  const blockedMccs = asStringArray(data.blocked_mccs);
  if (allowedMccs === undefined || blockedMccs === undefined) return null;
  return { perAuthorizationCents: perAuth, limits, allowedMccs, blockedMccs };
}

export function toWireSpendingControls(input: AgentCardSpendingControlsInput): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (input.perAuthorizationCents !== undefined) out.per_authorization_cents = input.perAuthorizationCents;
  if (input.limits !== undefined) {
    out.limits = input.limits === null
      ? null
      : input.limits.map((lim) => ({ interval: lim.interval, amount_cents: lim.amountCents }));
  }
  if (input.allowedMccs !== undefined) out.allowed_mccs = input.allowedMccs;
  if (input.blockedMccs !== undefined) out.blocked_mccs = input.blockedMccs;
  return out;
}

export function asApiInfo(data: unknown): AgentCardApiInfo | null {
  if (!isPlainRecord(data) || data.object !== "api_v2") return null;
  if (typeof data.organization_id !== "string" || typeof data.test_mode !== "boolean") return null;
  return {
    object: "api_v2",
    organizationId: data.organization_id,
    testMode: data.test_mode,
    ...(typeof data.mode === "string" ? { mode: data.mode } : {}),
  };
}

export function asCardSummary(data: unknown): AgentCardSummary | null {
  if (!isPlainRecord(data) || data.object !== "card") return null;
  if (
    typeof data.id !== "string" ||
    typeof data.status !== "string" ||
    typeof data.type !== "string" ||
    typeof data.spend_limit_cents !== "number" ||
    typeof data.balance_cents !== "number" ||
    typeof data.last4 !== "string" ||
    typeof data.expiry !== "string" ||
    typeof data.created_at !== "string"
  ) {
    return null;
  }
  let spendingControls: AgentCardSpendingControls | undefined;
  if (data.spending_controls !== undefined && data.spending_controls !== null) {
    const parsed = asSpendingControls(data.spending_controls);
    if (parsed === null) return null;
    spendingControls = parsed;
  }
  return {
    object: "card",
    id: data.id,
    status: data.status,
    type: data.type,
    spendLimitCents: data.spend_limit_cents,
    balanceCents: data.balance_cents,
    ...(spendingControls !== undefined ? { spendingControls } : {}),
    last4: data.last4,
    expiry: data.expiry,
    ...(typeof data.user_id === "string" || data.user_id === null ? { userId: data.user_id } : {}),
    ...(typeof data.cardholder_name === "string" ? { cardholderName: data.cardholder_name } : {}),
    ...(typeof data.billing_address === "string" ? { billingAddress: data.billing_address } : {}),
    ...(typeof data.funds_source === "string" ? { fundsSource: data.funds_source } : {}),
    ...(typeof data.transfer_id === "string" ? { transferId: data.transfer_id } : {}),
    ...(typeof data.closed_reason === "string" ? { closedReason: data.closed_reason } : {}),
    ...(typeof data.card_expires_at === "string" ? { cardExpiresAt: data.card_expires_at } : {}),
    createdAt: data.created_at,
  };
}

export function asCardFunding(data: unknown): AgentCardFunding | null {
  if (!isPlainRecord(data) || data.object !== "card_funding") return null;
  if (data.status !== "funding_in_progress" || typeof data.retry_after_seconds !== "number") return null;
  return {
    object: "card_funding",
    status: "funding_in_progress",
    retryAfterSeconds: data.retry_after_seconds,
    ...(typeof data.transfer_id === "string" ? { transferId: data.transfer_id } : {}),
    ...(typeof data.message === "string" ? { message: data.message } : {}),
  };
}

export function asCardList(
  data: unknown,
): { readonly cards: ReadonlyArray<AgentCardSummary>; readonly cursor: string | null; readonly hasMore: boolean } | null {
  if (!isPlainRecord(data) || data.object !== "list" || !Array.isArray(data.data)) return null;
  if (typeof data.has_more !== "boolean") return null;
  if (data.cursor !== null && typeof data.cursor !== "string") return null;
  const cards: Array<AgentCardSummary> = [];
  for (const item of data.data) {
    const parsed = asCardSummary(item);
    if (parsed === null) return null;
    cards.push(parsed);
  }
  return { cards, cursor: data.cursor, hasMore: data.has_more };
}

export function asCardCredentials(data: unknown): AgentCardCredentials | null {
  if (!isPlainRecord(data) || data.object !== "card_credentials") return null;
  if (
    typeof data.id !== "string" ||
    typeof data.number !== "string" ||
    typeof data.exp_month !== "string" ||
    typeof data.exp_year !== "string" ||
    typeof data.cvc !== "string" ||
    typeof data.last4 !== "string"
  ) {
    return null;
  }
  const mm = data.exp_month.padStart(2, "0");
  const yy = data.exp_year.length >= 2 ? data.exp_year.slice(-2) : data.exp_year;
  return {
    object: "card_credentials",
    id: data.id,
    number: data.number,
    expMonth: data.exp_month,
    expYear: data.exp_year,
    cvc: data.cvc,
    last4: data.last4,
    expiry: `${mm}/${yy}`,
    ...(typeof data.cardholder_name === "string" ? { cardholderName: data.cardholder_name } : {}),
    ...(typeof data.billing_address === "string" ? { billingAddress: data.billing_address } : {}),
  };
}

export function asCompanyWallet(data: unknown): AgentCardCompanyWallet | null {
  if (!isPlainRecord(data) || data.object !== "company_wallet") return null;
  if (
    typeof data.livemode !== "boolean" ||
    typeof data.balance_cents !== "number" ||
    typeof data.committed_cents !== "number" ||
    typeof data.available_cents !== "number"
  ) {
    return null;
  }
  return {
    object: "company_wallet",
    livemode: data.livemode,
    balanceCents: data.balance_cents,
    committedCents: data.committed_cents,
    availableCents: data.available_cents,
    ...(typeof data.flow_of_funds === "string" ? { flowOfFunds: data.flow_of_funds } : {}),
    ...(typeof data.default_funds_source === "string" ? { defaultFundsSource: data.default_funds_source } : {}),
  };
}

export function asTestTransaction(data: unknown): AgentCardTestTransaction | null {
  if (!isPlainRecord(data) || data.object !== "test_transaction") return null;
  if (
    typeof data.id !== "string" ||
    typeof data.card_id !== "string" ||
    typeof data.amount_cents !== "number" ||
    typeof data.merchant !== "string" ||
    typeof data.status !== "string" ||
    typeof data.simulated !== "boolean" ||
    !Array.isArray(data.events) ||
    !data.events.every((e) => typeof e === "string")
  ) {
    return null;
  }
  const card = asCardSummary(data.card);
  if (card === null) return null;
  return {
    object: "test_transaction",
    id: data.id,
    cardId: data.card_id,
    amountCents: data.amount_cents,
    merchant: data.merchant,
    ...(typeof data.mcc === "string" ? { mcc: data.mcc } : {}),
    status: data.status,
    ...(typeof data.decline_reason === "string" ? { declineReason: data.decline_reason } : {}),
    ...(typeof data.original_transaction_id === "string"
      ? { originalTransactionId: data.original_transaction_id }
      : {}),
    simulated: data.simulated,
    events: data.events,
    card,
  };
}
