/**
 * AgentCard `/api/v2` read, company-wallet, and sandbox simulation operations.
 *
 * Keeps `agentcard.ts` focused on Mandate-gated card issuance, idempotent
 * `202` collection, credential retrieval, and cascade cancellation.
 */

import {
  asApiInfo,
  asCardCredentials,
  asCardList,
  asCardSummary,
  asCompanyWallet,
  asTestTransaction,
} from "./agentcard-parse.js";
import type {
  AgentCardListInput,
  AgentCardPaymentAdapter,
  AgentCardTestChargeInput,
  AgentCardTestFundInput,
} from "./agentcard-types.js";
import { encodePathId, extractUpstreamError, fetchRailJson } from "./http-util.js";
import { redactPaymentValue } from "./redact.js";
import type { FetchLike, PaymentDecisionResult, PaymentDenial } from "./types.js";

export type AgentCardAuthResult =
  | { readonly ok: true; readonly headers: Record<string, string>; readonly secrets: ReadonlyArray<string> }
  | { readonly ok: false; readonly denial: PaymentDenial };

export function agentCardRailError(detail: string, upstreamStatus?: number, upstreamCode?: string | null): PaymentDenial {
  return {
    ok: false,
    code: "rail_error",
    detail,
    tamper: false,
    ...(upstreamStatus !== undefined ? { upstreamStatus } : {}),
    ...(upstreamCode !== undefined ? { upstreamCode } : {}),
  };
}

export function createAgentCardReadAndSandboxOps(deps: {
  readonly baseUrl: string;
  readonly fetchFn: FetchLike;
  readonly resolveAuth: () => Promise<AgentCardAuthResult>;
}): Pick<
  AgentCardPaymentAdapter,
  | "getApiInfo"
  | "getCard"
  | "listCards"
  | "getCardCredentials"
  | "getCardDetails"
  | "getCompanyWallet"
  | "testFundCompanyWallet"
  | "testChargeCard"
> {
  async function getAuthed<T>(
    path: string,
    parse: (data: unknown) => T | null,
    malformedMsg: string,
    notFoundCode?: "card_not_found",
  ): Promise<
    PaymentDecisionResult<{
      readonly parsed: T;
      readonly data: unknown;
      readonly secrets: ReadonlyArray<string>;
      readonly headers: Readonly<Record<string, string>>;
    }>
  > {
    const auth = await deps.resolveAuth();
    if (!auth.ok) return auth.denial;
    const res = await fetchRailJson(deps.fetchFn, `${deps.baseUrl}${path}`, { method: "GET", headers: auth.headers }, auth.secrets);
    if (!res.ok) return agentCardRailError(res.detail, res.status);
    if (res.response.status === 404 && notFoundCode !== undefined) {
      return { ok: false, code: notFoundCode, detail: "AgentCard virtual card not found", tamper: false, upstreamStatus: 404 };
    }
    if (!res.response.ok) {
      const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
      return agentCardRailError(err.detail, res.response.status, err.upstreamCode);
    }
    const parsed = parse(res.response.data);
    if (parsed === null) return agentCardRailError(malformedMsg, res.response.status);
    return { ok: true, parsed, data: res.response.data, secrets: auth.secrets, headers: res.response.headers };
  }

  const getCardCredentials: AgentCardPaymentAdapter["getCardCredentials"] = async (cardId) => {
    const encoded = encodePathId(cardId, "cardId");
    if (encoded === null) return { ok: false, code: "card_not_found", detail: "Invalid cardId", tamper: true };
    const res = await getAuthed(
      `/api/v2/cards/${encoded}/credentials`,
      asCardCredentials,
      "AgentCard returned malformed card credentials",
      "card_not_found",
    );
    if (!res.ok) return res;
    const redacted = redactPaymentValue(res.data, [...res.secrets, res.parsed.number]);
    return { ok: true, credentials: res.parsed, redacted, headers: res.headers };
  };

  return {
    getApiInfo: async () => {
      const res = await getAuthed("/api/v2", asApiInfo, "AgentCard returned malformed API info payload");
      return res.ok ? { ok: true, info: res.parsed, headers: res.headers } : res;
    },
    getCard: async (cardId) => {
      const encoded = encodePathId(cardId, "cardId");
      if (encoded === null) return { ok: false, code: "card_not_found", detail: "Invalid cardId", tamper: true };
      const res = await getAuthed(`/api/v2/cards/${encoded}`, asCardSummary, "AgentCard returned malformed card summary", "card_not_found");
      return res.ok ? { ok: true, card: res.parsed, headers: res.headers } : res;
    },
    listCards: async (input?: AgentCardListInput) => {
      const params = new URLSearchParams();
      if (input?.limit !== undefined) params.set("limit", String(input.limit));
      if (input?.cursor !== undefined) params.set("cursor", input.cursor);
      if (input?.userId !== undefined) params.set("user_id", input.userId);
      if (input?.status !== undefined) params.set("status", input.status);
      const qs = params.toString();
      const res = await getAuthed(`/api/v2/cards${qs ? `?${qs}` : ""}`, asCardList, "AgentCard returned malformed card list");
      return res.ok ? { ok: true, cards: res.parsed.cards, cursor: res.parsed.cursor, hasMore: res.parsed.hasMore, headers: res.headers } : res;
    },
    getCardCredentials,
    getCardDetails: async (cardId) => {
      const res = await getCardCredentials(cardId);
      if (!res.ok) return res;
      return {
        ok: true,
        details: { ...res.credentials, pan: res.credentials.number, cvv: res.credentials.cvc },
        redacted: res.redacted,
        headers: res.headers,
      };
    },
    getCompanyWallet: async () => {
      const res = await getAuthed("/api/v2/company_wallet", asCompanyWallet, "AgentCard returned malformed company wallet payload");
      return res.ok ? { ok: true, wallet: res.parsed, headers: res.headers } : res;
    },
    testFundCompanyWallet: async (input: AgentCardTestFundInput) => {
      if (!Number.isSafeInteger(input.amountCents) || input.amountCents < 1 || input.amountCents > 10_000_000) {
        return { ok: false, code: "invalid_structure", detail: "testFundCompanyWallet amountCents must be an integer between 1 and 10000000", tamper: true };
      }
      const auth = await deps.resolveAuth();
      if (!auth.ok) return auth.denial;
      const res = await fetchRailJson(
        deps.fetchFn,
        `${deps.baseUrl}/api/v2/company_wallet/test_fund`,
        { method: "POST", headers: auth.headers, body: { amount_cents: input.amountCents } },
        auth.secrets,
      );
      if (!res.ok) return agentCardRailError(res.detail, res.status);
      if (!res.response.ok) {
        const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
        return agentCardRailError(err.detail, res.response.status, err.upstreamCode);
      }
      const wallet = asCompanyWallet(res.response.data);
      if (wallet === null) return agentCardRailError("AgentCard returned malformed company wallet payload", res.response.status);
      return { ok: true, wallet, headers: res.response.headers };
    },
    testChargeCard: async (cardId: string, input?: AgentCardTestChargeInput) => {
      const encoded = encodePathId(cardId, "cardId");
      if (encoded === null) return { ok: false, code: "card_not_found", detail: "Invalid cardId", tamper: true };
      const auth = await deps.resolveAuth();
      if (!auth.ok) return auth.denial;
      const body =
        input === undefined
          ? undefined
          : {
              ...(input.amountCents !== undefined ? { amount_cents: input.amountCents } : {}),
              ...(input.merchant !== undefined ? { merchant: input.merchant } : {}),
              ...(input.mcc !== undefined ? { mcc: input.mcc } : {}),
            };
      const res = await fetchRailJson(
        deps.fetchFn,
        `${deps.baseUrl}/api/v2/cards/${encoded}/test_charge`,
        { method: "POST", headers: auth.headers, ...(body !== undefined && Object.keys(body).length > 0 ? { body } : {}) },
        auth.secrets,
      );
      if (!res.ok) return agentCardRailError(res.detail, res.status);
      if (res.response.status === 404) return { ok: false, code: "card_not_found", detail: "AgentCard virtual card not found", tamper: false, upstreamStatus: 404 };
      if (!res.response.ok) {
        const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
        return agentCardRailError(err.detail, res.response.status, err.upstreamCode);
      }
      const transaction = asTestTransaction(res.response.data);
      if (transaction === null) return agentCardRailError("AgentCard returned malformed test transaction payload", res.response.status);
      return { ok: true, transaction, headers: res.response.headers };
    },
  };
}
