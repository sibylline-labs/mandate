/**
 * Mandate-gated AgentCard `/api/v2` virtual-card payment adapter.
 *
 * Pure ES2022 + WebCrypto + Fetch API (zero Node built-ins, zero runtime deps):
 *  - OAuth2 client credentials (`POST /api/v2/oauth/token`) with 1h JWT cache & single-flight
 *  - `issueCard` (`POST /api/v2/cards`, `200`/`201` synchronous Card or `202` async CardFunding)
 *  - `collectPendingCard` (`POST /api/v2/cards` retry with same `Idempotency-Key` after `202`)
 *  - `closeCard` (`POST /api/v2/cards/:card_id/close`) & cascade cancel on `gate.revokeRoot()`
 *  - Read & sandbox operations via `agentcard-ops.ts`
 */

import { createAgentCardAuthResolver, DEFAULT_AGENTCARD_BASE_URL } from "./agentcard-oauth.js";
import { agentCardRailError, createAgentCardReadAndSandboxOps } from "./agentcard-ops.js";
import { asCardFunding, asCardSummary, toWireSpendingControls } from "./agentcard-parse.js";
import type { AgentCardAdapterOptions, AgentCardIssueOutcome, AgentCardPaymentAdapter } from "./agentcard-types.js";
import { encodePathId, extractUpstreamError, fetchRailJson, normalizeRailBaseUrl } from "./http-util.js";
import { redactPaymentValue } from "./redact.js";
import { isValidIdempotencyKey } from "./scopes.js";
import type { PaymentCurrency, PaymentDecisionResult, PaymentMandateGrant } from "./types.js";

interface PendingCardIssuance {
  readonly grant: PaymentMandateGrant;
  readonly reservationId: string | null;
  readonly amountCents: number;
  readonly currency: PaymentCurrency;
  readonly idempotencyKey: string;
  readonly body: Record<string, unknown>;
}

/** Construct a lazy Mandate-gated AgentCard `/api/v2` virtual-card payment adapter. */
export function createAgentCardPaymentAdapter(options: AgentCardAdapterOptions): AgentCardPaymentAdapter {
  const baseUrl = normalizeRailBaseUrl(
    options.baseUrl ?? DEFAULT_AGENTCARD_BASE_URL,
    options.allowInsecureHttp === true,
    "createAgentCardPaymentAdapter",
  );
  const fetchFn = options.fetch ?? globalThis.fetch;
  const defaultCurrency: PaymentCurrency = options.defaultCurrency ?? "USD";
  const resolveAuth = createAgentCardAuthResolver(options, baseUrl, fetchFn);
  const pendingIssues = new Map<string, PendingCardIssuance>();

  async function submitCardCreate(
    body: Record<string, unknown>,
    grant: PaymentMandateGrant,
    amountCents: number,
    currency: PaymentCurrency,
    reservationId: string | null,
    idempotencyKey: string | undefined,
    scopedIdempotencyKey: string | null,
    isRetryCollection: boolean,
  ): Promise<PaymentDecisionResult<AgentCardIssueOutcome>> {
    const auth = await resolveAuth();
    if (!auth.ok) {
      if (!isRetryCollection) {
        options.gate.releaseReservation(reservationId);
        if (scopedIdempotencyKey !== null) options.gate.idempotencyStore.markFailedPreIssuance(scopedIdempotencyKey, auth.denial.code);
      }
      return auth.denial;
    }

    const headers: Record<string, string> = {
      ...auth.headers,
      ...(idempotencyKey !== undefined ? { "Idempotency-Key": idempotencyKey } : {}),
    };
    const res = await fetchRailJson(fetchFn, `${baseUrl}/api/v2/cards`, { method: "POST", headers, body }, auth.secrets);
    if (!res.ok) {
      if (!isRetryCollection && scopedIdempotencyKey !== null) {
        options.gate.idempotencyStore.markUncertain(scopedIdempotencyKey, res.code);
      }
      return agentCardRailError(res.detail, res.status);
    }

    if (!res.response.ok) {
      const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
      if (res.response.status === 409) {
        if (!isRetryCollection && scopedIdempotencyKey !== null) {
          options.gate.idempotencyStore.markUncertain(scopedIdempotencyKey, "idempotency_conflict");
        }
        return { ok: false, code: "idempotency_conflict", detail: err.detail, tamper: false, upstreamStatus: 409, upstreamCode: err.upstreamCode };
      }
      if (res.response.status === 422 && err.upstreamCode === "idempotency_key_reused") {
        if (scopedIdempotencyKey !== null) {
          pendingIssues.delete(scopedIdempotencyKey);
          options.gate.idempotencyStore.markFailedPreIssuance(scopedIdempotencyKey, "idempotency_key_reused");
        }
        options.gate.releaseReservation(reservationId);
        return { ok: false, code: "idempotency_conflict", detail: err.detail, tamper: false, upstreamStatus: 422, upstreamCode: err.upstreamCode };
      }
      if (res.response.status >= 400 && res.response.status < 500) {
        options.gate.releaseReservation(reservationId);
        if (scopedIdempotencyKey !== null) {
          pendingIssues.delete(scopedIdempotencyKey);
          options.gate.idempotencyStore.markFailedPreIssuance(scopedIdempotencyKey, err.upstreamCode ?? `http_${res.response.status}`);
        }
        return agentCardRailError(err.detail, res.response.status, err.upstreamCode);
      }
      if (!isRetryCollection && scopedIdempotencyKey !== null) {
        options.gate.idempotencyStore.markUncertain(scopedIdempotencyKey, err.upstreamCode ?? `http_${res.response.status}`);
      }
      return agentCardRailError(err.detail, res.response.status, err.upstreamCode);
    }

    if (res.response.status === 202) {
      const funding = asCardFunding(res.response.data);
      if (funding === null) {
        if (!isRetryCollection && scopedIdempotencyKey !== null) {
          options.gate.idempotencyStore.markUncertain(scopedIdempotencyKey, "invalid_response");
        }
        return agentCardRailError("AgentCard returned malformed 202 funding payload", 202);
      }
      if (scopedIdempotencyKey !== null && idempotencyKey !== undefined) {
        pendingIssues.set(scopedIdempotencyKey, { grant, reservationId, amountCents, currency, idempotencyKey, body });
      }
      return {
        ok: true,
        pending: true,
        grant,
        funding,
        redacted: redactPaymentValue(res.response.data, auth.secrets),
        headers: res.response.headers,
      };
    }

    const card = asCardSummary(res.response.data);
    if (card === null) {
      if (!isRetryCollection && scopedIdempotencyKey !== null) {
        options.gate.idempotencyStore.markUncertain(scopedIdempotencyKey, "invalid_response");
      }
      return agentCardRailError("AgentCard returned malformed card payload", res.response.status);
    }

    if (scopedIdempotencyKey !== null) {
      pendingIssues.delete(scopedIdempotencyKey);
      options.gate.idempotencyStore.markIssued(scopedIdempotencyKey, card.id);
    }
    options.gate.stateStore.registerResource({
      rail: "agentcard",
      kind: "virtual_card",
      resourceId: card.id,
      rootId: grant.rootId,
      chainDigest: grant.chainDigest,
      handlerKey,
      amountCents,
      currency,
    });
    return {
      ok: true,
      pending: false,
      grant,
      card,
      redacted: redactPaymentValue(res.response.data, auth.secrets),
      headers: res.response.headers,
    };
  }

  async function closeCardInternal(cardId: string) {
    const encoded = encodePathId(cardId, "cardId");
    if (encoded === null) return { ok: false as const, code: "card_not_found" as const, detail: "Invalid cardId", tamper: true };
    const auth = await resolveAuth();
    if (!auth.ok) return auth.denial;
    const res = await fetchRailJson(fetchFn, `${baseUrl}/api/v2/cards/${encoded}/close`, { method: "POST", headers: auth.headers }, auth.secrets);
    if (!res.ok) return agentCardRailError(res.detail, res.status);
    if (res.response.status === 404) return { ok: false as const, code: "card_not_found" as const, detail: "AgentCard virtual card not found", tamper: false, upstreamStatus: 404 };
    if (!res.response.ok) {
      const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
      return agentCardRailError(err.detail, res.response.status, err.upstreamCode);
    }
    const card = asCardSummary(res.response.data);
    options.gate.stateStore.markResourceClosed(cardId);
    return { ok: true as const, cardId, status: res.response.status, ...(card !== null ? { card } : {}) };
  }

  const handlerKey = options.gate.registerCancelHandler("agentcard", async (resource) => {
    if (resource.kind !== "virtual_card") return { ok: false, detail: `Unsupported AgentCard resource kind ${resource.kind}` };
    const res = await closeCardInternal(resource.resourceId);
    return res.ok ? { ok: true, status: res.status } : { ok: false, status: res.upstreamStatus, detail: res.detail };
  });

  const readAndSandboxOps = createAgentCardReadAndSandboxOps({ baseUrl, fetchFn, resolveAuth });

  return {
    baseUrl,
    ...readAndSandboxOps,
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

      const userId = input.userId ?? input.cardholderId ?? options.defaultUserId;
      if (typeof userId !== "string" || userId.trim().length === 0) {
        options.gate.releaseReservation(authz.reservationId);
        if (authz.scopedIdempotencyKey !== null) {
          options.gate.idempotencyStore.markFailedPreIssuance(authz.scopedIdempotencyKey, "rail_misconfigured");
        }
        return { ok: false, code: "rail_misconfigured", detail: "AgentCard v2 issueCard requires userId (or cardholderId)", tamper: false };
      }

      const body: Record<string, unknown> = {
        user_id: userId,
        amount_cents: input.amountCents,
        ...(input.type !== undefined ? { type: input.type } : {}),
        ...(input.expiresAt !== undefined ? { expires_at: input.expiresAt } : {}),
        ...(input.scopePreset !== undefined ? { scope_preset: input.scopePreset } : {}),
        ...(input.spendingControls !== undefined ? { spending_controls: toWireSpendingControls(input.spendingControls) } : {}),
      };
      return submitCardCreate(
        body,
        authz.grant,
        input.amountCents,
        currency,
        authz.reservationId,
        input.idempotencyKey,
        authz.scopedIdempotencyKey,
        false,
      );
    },
    collectPendingCard: async (idempotencyKey) => {
      if (!isValidIdempotencyKey(idempotencyKey)) {
        return { ok: false, code: "invalid_structure", detail: "Idempotency-Key must be 1..255 safe characters without bearer prefixes", tamper: true };
      }
      const scopedKey = `agentcard:issue:${idempotencyKey}`;
      const pending = pendingIssues.get(scopedKey);
      const record = options.gate.idempotencyStore.get(scopedKey);
      if (pending === undefined || record?.status !== "pending") {
        return { ok: false, code: "idempotency_conflict", detail: "No pending card issuance found for Idempotency-Key", tamper: false };
      }
      return submitCardCreate(
        pending.body,
        pending.grant,
        pending.amountCents,
        pending.currency,
        pending.reservationId,
        pending.idempotencyKey,
        scopedKey,
        true,
      );
    },
    closeCard: closeCardInternal,
  };
}
