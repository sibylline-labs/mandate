/**
 * Mandate-gated AgentCard virtual-card payment adapter.
 *
 * Pure ES2022 + WebCrypto + Fetch API (zero Node built-ins, zero runtime deps):
 *  - `issueCard` (`POST /api/v1/cards`, `{ amountCents, cardholderId? }`) gated by
 *    Mandate chain verification, `X-Mandate-Pop`, `narrows()` cap checks, cumulative
 *    spend ceilings, and write-reconcile-key-first `Idempotency-Key` safety
 *  - `getCard` (`GET /api/v1/cards/:id`) and `getCardDetails` (`GET /api/v1/cards/:id/details`)
 *  - `closeCard` (`DELETE /api/v1/cards/:id`) called directly or automatically on root cascade revoke
 */

import type {
  AgentCardAdapterOptions,
  AgentCardDetails,
  AgentCardPaymentAdapter,
  AgentCardSummary,
} from "./agentcard-types.js";
import {
  encodePathId,
  extractUpstreamError,
  fetchRailJson,
  isPlainRecord,
  normalizeRailBaseUrl,
} from "./http-util.js";
import { redactPaymentValue } from "./redact.js";
import type { PaymentCurrency, PaymentDenial } from "./types.js";

const DEFAULT_AGENTCARD_BASE_URL = "https://api.agentcard.sh";

function asCardSummary(data: unknown): AgentCardSummary | null {
  if (!isPlainRecord(data) || typeof data.id !== "string" || typeof data.status !== "string") {
    return null;
  }
  const spendLimit = typeof data.spendLimitCents === "number" ? data.spendLimitCents : data.amountCents;
  if (typeof spendLimit !== "number") return null;
  return {
    id: data.id,
    ...(typeof data.cardholderId === "string" ? { cardholderId: data.cardholderId } : {}),
    ...(typeof data.last4 === "string" ? { last4: data.last4 } : {}),
    ...(typeof data.expiry === "string" ? { expiry: data.expiry } : {}),
    spendLimitCents: spendLimit,
    ...(typeof data.balanceCents === "number" ? { balanceCents: data.balanceCents } : {}),
    status: data.status,
    ...(typeof data.createdAt === "string" ? { createdAt: data.createdAt } : {}),
  };
}

function asCardDetails(data: unknown): AgentCardDetails | null {
  const summary = asCardSummary(data);
  if (summary === null || !isPlainRecord(data)) return null;
  if (typeof data.pan !== "string" || typeof data.cvv !== "string") return null;
  return { ...summary, pan: data.pan, cvv: data.cvv };
}

/** Construct a lazy Mandate-gated AgentCard virtual-card payment adapter. */
export function createAgentCardPaymentAdapter(options: AgentCardAdapterOptions): AgentCardPaymentAdapter {
  const baseUrl = normalizeRailBaseUrl(
    options.baseUrl ?? DEFAULT_AGENTCARD_BASE_URL,
    options.allowInsecureHttp === true,
    "createAgentCardPaymentAdapter",
  );
  const fetchFn = options.fetch ?? globalThis.fetch;
  const defaultCurrency: PaymentCurrency = options.defaultCurrency ?? "USD";

  async function resolveAuth(): Promise<
    | { readonly ok: true; readonly headers: Record<string, string>; readonly secrets: ReadonlyArray<string> }
    | { readonly ok: false; readonly denial: PaymentDenial }
  > {
    let token: string | undefined = options.accessToken;
    if (options.getAccessToken !== undefined) {
      try {
        token = await options.getAccessToken();
      } catch (err) {
        const name = err instanceof Error ? err.name : "TokenProviderError";
        return {
          ok: false,
          denial: { ok: false, code: "rail_misconfigured", detail: `AgentCard access token provider failed (${name})`, tamper: false },
        };
      }
    }
    if (typeof token !== "string" || token.trim().length === 0) {
      return {
        ok: false,
        denial: { ok: false, code: "rail_misconfigured", detail: "AgentCard accessToken must be configured", tamper: false },
      };
    }
    return { ok: true, headers: { Authorization: `Bearer ${token}` }, secrets: [token] };
  }

  async function closeCardInternal(cardId: string) {
    const encoded = encodePathId(cardId, "cardId");
    if (encoded === null) return { ok: false as const, code: "card_not_found" as const, detail: "Invalid cardId", tamper: true };
    const auth = await resolveAuth();
    if (!auth.ok) return auth.denial;
    const res = await fetchRailJson(fetchFn, `${baseUrl}/api/v1/cards/${encoded}`, { method: "DELETE", headers: auth.headers }, auth.secrets);
    if (!res.ok) return { ok: false as const, code: "rail_error" as const, detail: res.detail, tamper: false, upstreamStatus: res.status };
    if (res.response.status === 404) return { ok: false as const, code: "card_not_found" as const, detail: "AgentCard virtual card not found", tamper: false, upstreamStatus: 404 };
    if (!res.response.ok) {
      const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
      return { ok: false as const, code: "rail_error" as const, detail: err.detail, tamper: false, upstreamStatus: res.response.status, upstreamCode: err.upstreamCode };
    }
    options.gate.stateStore.markResourceClosed(cardId);
    return { ok: true as const, cardId, status: res.response.status };
  }

  const handlerKey = options.gate.registerCancelHandler("agentcard", async (resource) => {
    if (resource.kind !== "virtual_card") return { ok: false, detail: `Unsupported AgentCard resource kind ${resource.kind}` };
    const res = await closeCardInternal(resource.resourceId);
    return res.ok ? { ok: true, status: res.status } : { ok: false, status: res.upstreamStatus, detail: res.detail };
  });

  return {
    baseUrl,
    issueCard: async (input) => {
      const currency = input.currency ?? defaultCurrency;
      const authz = await options.gate.authorize({
        rail: "agentcard",
        operation: "issue_card",
        amountCents: input.amountCents,
        currency,
        ...(input.merchantRef !== undefined ? { merchant: input.merchantRef } : {}),
        credential: input.credential,
        reserveSpend: true,
        ...(input.idempotencyKey !== undefined
          ? { idempotencyKey: input.idempotencyKey, idempotencyNamespace: "agentcard:issue" }
          : {}),
      });
      if (!authz.ok) return authz;

      const auth = await resolveAuth();
      if (!auth.ok) {
        options.gate.releaseReservation(authz.reservationId);
        if (authz.scopedIdempotencyKey !== null) options.gate.idempotencyStore.markFailedPreIssuance(authz.scopedIdempotencyKey, auth.denial.code);
        return auth.denial;
      }

      const body = { amountCents: input.amountCents, ...(input.cardholderId !== undefined ? { cardholderId: input.cardholderId } : {}) };
      const headers: Record<string, string> = {
        ...auth.headers,
        ...(input.idempotencyKey !== undefined ? { "Idempotency-Key": input.idempotencyKey } : {}),
      };

      const res = await fetchRailJson(fetchFn, `${baseUrl}/api/v1/cards`, { method: "POST", headers, body }, auth.secrets);
      if (!res.ok) {
        if (authz.scopedIdempotencyKey !== null) options.gate.idempotencyStore.markUncertain(authz.scopedIdempotencyKey, res.code);
        return { ok: false, code: "rail_error", detail: res.detail, tamper: false, upstreamStatus: res.status };
      }
      if (!res.response.ok) {
        const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
        if (res.response.status === 409) {
          if (authz.scopedIdempotencyKey !== null) options.gate.idempotencyStore.markUncertain(authz.scopedIdempotencyKey, "idempotency_conflict");
          return { ok: false, code: "idempotency_conflict", detail: err.detail, tamper: false, upstreamStatus: 409, upstreamCode: err.upstreamCode };
        }
        if (res.response.status >= 400 && res.response.status < 500) {
          options.gate.releaseReservation(authz.reservationId);
          if (authz.scopedIdempotencyKey !== null) options.gate.idempotencyStore.markFailedPreIssuance(authz.scopedIdempotencyKey, err.upstreamCode ?? `http_${res.response.status}`);
          return { ok: false, code: "rail_error", detail: err.detail, tamper: false, upstreamStatus: res.response.status, upstreamCode: err.upstreamCode };
        }
        if (authz.scopedIdempotencyKey !== null) options.gate.idempotencyStore.markUncertain(authz.scopedIdempotencyKey, err.upstreamCode ?? `http_${res.response.status}`);
        return { ok: false, code: "rail_error", detail: err.detail, tamper: false, upstreamStatus: res.response.status, upstreamCode: err.upstreamCode };
      }

      const card = asCardSummary(res.response.data);
      if (card === null) {
        if (authz.scopedIdempotencyKey !== null) options.gate.idempotencyStore.markUncertain(authz.scopedIdempotencyKey, "invalid_response");
        return { ok: false, code: "rail_error", detail: "AgentCard returned malformed card payload", tamper: false, upstreamStatus: res.response.status };
      }

      if (authz.scopedIdempotencyKey !== null) options.gate.idempotencyStore.markIssued(authz.scopedIdempotencyKey, card.id);
      options.gate.stateStore.registerResource({
        rail: "agentcard",
        kind: "virtual_card",
        resourceId: card.id,
        rootId: authz.grant.rootId,
        chainDigest: authz.grant.chainDigest,
        handlerKey,
        amountCents: input.amountCents,
        currency,
      });
      return { ok: true, grant: authz.grant, card, redacted: redactPaymentValue(res.response.data, auth.secrets), headers: res.response.headers };
    },
    getCard: async (cardId) => {
      const encoded = encodePathId(cardId, "cardId");
      if (encoded === null) return { ok: false, code: "card_not_found", detail: "Invalid cardId", tamper: true };
      const auth = await resolveAuth();
      if (!auth.ok) return auth.denial;
      const res = await fetchRailJson(fetchFn, `${baseUrl}/api/v1/cards/${encoded}`, { method: "GET", headers: auth.headers }, auth.secrets);
      if (!res.ok) return { ok: false, code: "rail_error", detail: res.detail, tamper: false, upstreamStatus: res.status };
      if (res.response.status === 404) return { ok: false, code: "card_not_found", detail: "AgentCard virtual card not found", tamper: false, upstreamStatus: 404 };
      if (!res.response.ok) {
        const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
        return { ok: false, code: "rail_error", detail: err.detail, tamper: false, upstreamStatus: res.response.status, upstreamCode: err.upstreamCode };
      }
      const card = asCardSummary(res.response.data);
      if (card === null) return { ok: false, code: "rail_error", detail: "AgentCard returned malformed card summary", tamper: false, upstreamStatus: res.response.status };
      return { ok: true, card, headers: res.response.headers };
    },
    getCardDetails: async (cardId) => {
      const encoded = encodePathId(cardId, "cardId");
      if (encoded === null) return { ok: false, code: "card_not_found", detail: "Invalid cardId", tamper: true };
      const auth = await resolveAuth();
      if (!auth.ok) return auth.denial;
      const res = await fetchRailJson(fetchFn, `${baseUrl}/api/v1/cards/${encoded}/details`, { method: "GET", headers: auth.headers }, auth.secrets);
      if (!res.ok) return { ok: false, code: "rail_error", detail: res.detail, tamper: false, upstreamStatus: res.status };
      if (res.response.status === 404) return { ok: false, code: "card_not_found", detail: "AgentCard virtual card not found", tamper: false, upstreamStatus: 404 };
      if (!res.response.ok) {
        const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
        return { ok: false, code: "rail_error", detail: err.detail, tamper: false, upstreamStatus: res.response.status, upstreamCode: err.upstreamCode };
      }
      const details = asCardDetails(res.response.data);
      if (details === null) return { ok: false, code: "rail_error", detail: "AgentCard returned malformed card details", tamper: false, upstreamStatus: res.response.status };
      return { ok: true, details, redacted: redactPaymentValue(res.response.data, auth.secrets), headers: res.response.headers };
    },
    closeCard: closeCardInternal,
  };
}
