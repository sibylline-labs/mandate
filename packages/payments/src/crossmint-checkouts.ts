/**
 * Crossmint Agent Checkouts lifecycle operations (`startCheckoutRun`,
 * `getCheckoutRun`, `submitCheckoutPayment`, `cancelCheckoutRun`).
 */

import {
  encodePathId,
  extractUpstreamError,
  fetchRailJson,
  isPlainRecord,
} from "./http-util.js";
import { redactPaymentText, redactPaymentValue } from "./redact.js";
import { formatMinorUnits } from "./scopes.js";
import type {
  CrossmintCheckoutMessage,
  CrossmintCheckoutRun,
  CrossmintPaymentAdapter,
  CrossmintPaymentMethod,
} from "./crossmint-types.js";
import type { FetchLike, PaymentDecisionResult, PaymentDenial, PaymentGate } from "./types.js";

export type CrossmintAuthBuilder = (
  useServerLane: boolean,
) => Promise<
  | { readonly ok: true; readonly headers: Record<string, string>; readonly secrets: ReadonlyArray<string> }
  | { readonly ok: false; readonly denial: PaymentDenial }
>;

export interface CrossmintCheckoutDeps {
  readonly baseUrl: string;
  readonly gate: PaymentGate;
  readonly fetchFn: FetchLike;
  readonly useServerLane: boolean;
  readonly configError: string | null;
  readonly getHandlerKey: () => string | undefined;
  readonly buildAuthHeaders: CrossmintAuthBuilder;
}

function asCheckoutRun(data: unknown): CrossmintCheckoutRun | null {
  if (!isPlainRecord(data) || typeof data.runId !== "string" || typeof data.status !== "string") {
    return null;
  }
  return data as unknown as CrossmintCheckoutRun;
}

function randomMessageId(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return `mndpay_${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

function asPaymentMethod(entry: unknown, secrets: ReadonlyArray<string>): CrossmintPaymentMethod | null {
  if (!isPlainRecord(entry)) return null;
  const paymentMethodId = typeof entry.paymentMethodId === "string"
    ? entry.paymentMethodId
    : typeof entry.id === "string"
      ? entry.id
      : null;
  if (paymentMethodId === null) return null;
  const card = isPlainRecord(entry.card) ? entry.card : null;
  const brand = typeof card?.brand === "string" ? card.brand : typeof entry.brand === "string" ? entry.brand : undefined;
  const last4 = typeof card?.last4 === "string" ? card.last4 : typeof entry.last4 === "string" ? entry.last4 : undefined;
  return {
    paymentMethodId,
    ...(typeof entry.type === "string" ? { type: entry.type } : {}),
    ...(typeof entry.status === "string" ? { status: entry.status } : {}),
    ...(brand !== undefined ? { brand } : {}),
    ...(last4 !== undefined ? { last4 } : {}),
    raw: redactPaymentValue(entry, secrets),
  };
}

export function createCrossmintCheckoutOps(
  deps: CrossmintCheckoutDeps,
): Pick<
  CrossmintPaymentAdapter,
  | "listPaymentMethods"
  | "startCheckoutRun"
  | "getCheckoutRun"
  | "getCheckoutMessages"
  | "submitCheckoutForm"
  | "submitCheckoutPayment"
  | "cancelCheckoutRun"
> {
  const misconfigured = (detail: string): PaymentDenial => ({
    ok: false,
    code: "rail_misconfigured",
    detail,
    tamper: false,
  });

  const cancelCheckoutRun: CrossmintPaymentAdapter["cancelCheckoutRun"] = async (runId) => {
    const encoded = encodePathId(runId, "runId");
    if (encoded === null) {
      return { ok: false, code: "intent_not_found", detail: "Invalid checkout runId", tamper: true };
    }
    const auth = await deps.buildAuthHeaders(deps.useServerLane);
    if (!auth.ok) return auth.denial;
    const res = await fetchRailJson(
      deps.fetchFn,
      `${deps.baseUrl}/agent-checkouts/${encoded}/cancel`,
      { method: "POST", headers: auth.headers },
      auth.secrets,
    );
    if (!res.ok) {
      return { ok: false, code: "rail_error", detail: res.detail, tamper: false, upstreamStatus: res.status };
    }
    if (!res.response.ok) {
      const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
      return { ok: false, code: "rail_error", detail: err.detail, tamper: false, upstreamStatus: res.response.status, upstreamCode: err.upstreamCode };
    }
    deps.gate.stateStore.markResourceClosed(runId);
    return { ok: true, runId, status: res.response.status };
  };

  const sendCheckoutMessage = async (
    runId: string,
    requestId: string,
    responsePayload: Record<string, unknown>,
    messageId: string | undefined,
    extraResourceId?: string,
  ): Promise<PaymentDecisionResult<{ readonly status: number; readonly data: unknown }>> => {
    const encodedRun = encodePathId(runId, "runId");
    if (encodedRun === null) return { ok: false, code: "intent_not_found", detail: "Invalid checkout runId", tamper: true };
    const runRes = deps.gate.stateStore.findResource(runId);
    const extraRes = extraResourceId ? deps.gate.stateStore.findResource(extraResourceId) : undefined;
    const rootId = runRes?.rootId ?? extraRes?.rootId;
    if (rootId !== undefined && deps.gate.stateStore.isRevoked(rootId)) {
      return { ok: false, code: "revoked", detail: redactPaymentText("Mandate root has been revoked", []), tamper: false };
    }
    const auth = await deps.buildAuthHeaders(deps.useServerLane);
    if (!auth.ok) return auth.denial;
    const body = {
      id: messageId ?? randomMessageId(),
      parts: [{ type: "input_response", requestId, action: "submit", response: responsePayload }],
    };
    const res = await fetchRailJson(deps.fetchFn, `${deps.baseUrl}/agent-checkouts/${encodedRun}/messages`, { method: "POST", headers: auth.headers, body }, auth.secrets);
    if (!res.ok) return { ok: false, code: "rail_error", detail: res.detail, tamper: false, upstreamStatus: res.status };
    if (!res.response.ok) {
      const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
      return { ok: false, code: "rail_error", detail: err.detail, tamper: false, upstreamStatus: res.response.status, upstreamCode: err.upstreamCode };
    }
    return { ok: true, status: res.response.status, data: res.response.data };
  };

  return {
    listPaymentMethods: async () => {
      if (deps.configError !== null) return misconfigured(deps.configError);
      const auth = await deps.buildAuthHeaders(false);
      if (!auth.ok) return auth.denial;
      const res = await fetchRailJson(deps.fetchFn, `${deps.baseUrl}/payment-methods`, { method: "GET", headers: auth.headers }, auth.secrets);
      if (!res.ok) return { ok: false, code: "rail_error", detail: res.detail, tamper: false, upstreamStatus: res.status };
      if (!res.response.ok) {
        const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
        return { ok: false, code: "rail_error", detail: err.detail, tamper: false, upstreamStatus: res.response.status, upstreamCode: err.upstreamCode };
      }
      const rawList = Array.isArray(res.response.data)
        ? res.response.data
        : isPlainRecord(res.response.data) && Array.isArray(res.response.data.data)
          ? res.response.data.data
          : null;
      if (rawList === null) {
        return { ok: false, code: "rail_error", detail: "Crossmint returned malformed payment methods list", tamper: false, upstreamStatus: res.response.status };
      }
      const paymentMethods: CrossmintPaymentMethod[] = [];
      for (const item of rawList) {
        const parsed = asPaymentMethod(item, auth.secrets);
        if (parsed !== null) paymentMethods.push(parsed);
      }
      return { ok: true, paymentMethods, headers: res.response.headers };
    },
    startCheckoutRun: async (input) => {
      if (deps.configError !== null) return misconfigured(deps.configError);
      const authz = await deps.gate.authorize({
        rail: "crossmint",
        operation: "start_checkout_run",
        amountCents: input.maxCostCents,
        currency: input.currency,
        ...(input.merchantRef !== undefined ? { merchant: input.merchantRef } : {}),
        credential: input.credential,
        reserveSpend: true,
        ...(input.idempotencyKey !== undefined
          ? { idempotencyKey: input.idempotencyKey, idempotencyNamespace: "crossmint:checkout" }
          : {}),
      });
      if (!authz.ok) return authz;

      const auth = await deps.buildAuthHeaders(deps.useServerLane);
      if (!auth.ok) {
        deps.gate.releaseReservation(authz.reservationId);
        if (authz.scopedIdempotencyKey !== null) {
          deps.gate.idempotencyStore.markFailedPreIssuance(authz.scopedIdempotencyKey, auth.denial.code);
        }
        return auth.denial;
      }

      const body = {
        request: { startUrl: input.startUrl.trim(), task: input.task.trim() },
        constraints: { maxCost: { amount: formatMinorUnits(input.maxCostCents), currency: input.currency } },
        ...(input.browserCountryCode
          ? { browser: { location: { type: "country", countryCode: input.browserCountryCode.trim() } } }
          : {}),
      };
      const res = await fetchRailJson(deps.fetchFn, `${deps.baseUrl}/agent-checkouts`, { method: "POST", headers: auth.headers, body }, auth.secrets);
      if (!res.ok) {
        if (authz.scopedIdempotencyKey !== null) deps.gate.idempotencyStore.markUncertain(authz.scopedIdempotencyKey, res.code);
        return { ok: false, code: "rail_error", detail: res.detail, tamper: false, upstreamStatus: res.status };
      }
      if (!res.response.ok) {
        const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
        if (res.response.status >= 400 && res.response.status < 500 && res.response.status !== 409) {
          deps.gate.releaseReservation(authz.reservationId);
          if (authz.scopedIdempotencyKey !== null) {
            deps.gate.idempotencyStore.markFailedPreIssuance(authz.scopedIdempotencyKey, err.upstreamCode ?? `http_${res.response.status}`);
          }
        } else if (authz.scopedIdempotencyKey !== null) {
          deps.gate.idempotencyStore.markUncertain(authz.scopedIdempotencyKey, err.upstreamCode ?? `http_${res.response.status}`);
        }
        return { ok: false, code: "rail_error", detail: err.detail, tamper: false, upstreamStatus: res.response.status, upstreamCode: err.upstreamCode };
      }

      const run = asCheckoutRun(res.response.data);
      if (run === null) {
        if (authz.scopedIdempotencyKey !== null) deps.gate.idempotencyStore.markUncertain(authz.scopedIdempotencyKey, "invalid_response");
        return { ok: false, code: "rail_error", detail: "Crossmint returned malformed checkout run", tamper: false, upstreamStatus: res.response.status };
      }
      if (authz.scopedIdempotencyKey !== null) deps.gate.idempotencyStore.markIssued(authz.scopedIdempotencyKey, run.runId);
      const handlerKey = deps.getHandlerKey();
      deps.gate.stateStore.registerResource({
        rail: "crossmint",
        kind: "checkout_run",
        resourceId: run.runId,
        rootId: authz.grant.rootId,
        chainDigest: authz.grant.chainDigest,
        ...(handlerKey !== undefined ? { handlerKey } : {}),
        amountCents: input.maxCostCents,
        currency: input.currency,
      });
      return { ok: true, grant: authz.grant, run, headers: res.response.headers };
    },
    getCheckoutRun: async (runId) => {
      const encoded = encodePathId(runId, "runId");
      if (encoded === null) return { ok: false, code: "intent_not_found", detail: "Invalid checkout runId", tamper: true };
      const auth = await deps.buildAuthHeaders(deps.useServerLane);
      if (!auth.ok) return auth.denial;
      const res = await fetchRailJson(deps.fetchFn, `${deps.baseUrl}/agent-checkouts/${encoded}`, { method: "GET", headers: auth.headers }, auth.secrets);
      if (!res.ok) return { ok: false, code: "rail_error", detail: res.detail, tamper: false, upstreamStatus: res.status };
      if (!res.response.ok) {
        const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
        return { ok: false, code: "rail_error", detail: err.detail, tamper: false, upstreamStatus: res.response.status, upstreamCode: err.upstreamCode };
      }
      const run = asCheckoutRun(res.response.data);
      if (run === null) return { ok: false, code: "rail_error", detail: "Crossmint returned malformed checkout run", tamper: false, upstreamStatus: res.response.status };
      return { ok: true, run, headers: res.response.headers };
    },
    getCheckoutMessages: async (runId, limit = 100) => {
      const encoded = encodePathId(runId, "runId");
      if (encoded === null) return { ok: false, code: "intent_not_found", detail: "Invalid checkout runId", tamper: true };
      const bounded = Math.max(1, Math.min(200, Math.trunc(limit)));
      const auth = await deps.buildAuthHeaders(deps.useServerLane);
      if (!auth.ok) return auth.denial;
      const res = await fetchRailJson(
        deps.fetchFn,
        `${deps.baseUrl}/agent-checkouts/${encoded}/messages?limit=${bounded}`,
        { method: "GET", headers: auth.headers },
        auth.secrets,
      );
      if (!res.ok) return { ok: false, code: "rail_error", detail: res.detail, tamper: false, upstreamStatus: res.status };
      if (!res.response.ok) {
        const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
        return { ok: false, code: "rail_error", detail: err.detail, tamper: false, upstreamStatus: res.response.status, upstreamCode: err.upstreamCode };
      }
      const rawList = Array.isArray(res.response.data)
        ? res.response.data
        : isPlainRecord(res.response.data) && Array.isArray(res.response.data.data)
          ? res.response.data.data
          : null;
      if (rawList === null) {
        return { ok: false, code: "rail_error", detail: "Crossmint returned malformed checkout messages", tamper: false, upstreamStatus: res.response.status };
      }
      return { ok: true, messages: rawList as ReadonlyArray<CrossmintCheckoutMessage>, headers: res.response.headers };
    },
    submitCheckoutForm: async (input) => {
      const sent = await sendCheckoutMessage(input.runId, input.requestId, { kind: "form", answers: input.answers }, input.messageId);
      return sent.ok ? { ok: true, runId: input.runId, requestId: input.requestId, status: sent.status, data: sent.data } : sent;
    },
    submitCheckoutPayment: async (input) => {
      const sent = await sendCheckoutMessage(
        input.runId,
        input.requestId,
        { kind: "payment", orderIntentId: input.orderIntentId },
        input.messageId,
        input.orderIntentId,
      );
      return sent.ok ? { ok: true, runId: input.runId, orderIntentId: input.orderIntentId, status: sent.status, data: sent.data } : sent;
    },
    cancelCheckoutRun,
  };
}
