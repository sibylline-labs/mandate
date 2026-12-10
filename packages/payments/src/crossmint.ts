/**
 * Mandate-gated Crossmint Agent Cards & Agent Checkouts payment adapter.
 *
 * Pure ES2022 + WebCrypto + Fetch API (zero Node built-ins, zero runtime deps):
 *  - Custom RS256 JWKS auth hook (`getUserJwt`) + optional server-key lane for Checkouts
 *  - Embeds verified Mandate digest and scope inside `description` (closed schema, <= 10,000 chars)
 *  - Write-reconcile-key-first `Idempotency-Key` protection on `mintCredential` (409 non-retryable)
 *  - Cascading `DELETE /order-intents/:id` and `POST /agent-checkouts/:runId/cancel` on root revoke
 */

import { createCrossmintCheckoutOps } from "./crossmint-checkouts.js";
import { encodePathId, extractUpstreamError, fetchRailJson, isPlainRecord, normalizeRailBaseUrl } from "./http-util.js";
import { redactPaymentValue } from "./redact.js";
import { formatMandateDescription, formatMinorUnits } from "./scopes.js";
import type { CrossmintAdapterOptions, CrossmintEnvironment, CrossmintOrderIntent, CrossmintPaymentAdapter } from "./crossmint-types.js";
import type { PaymentDenial } from "./types.js";

const STAGING_BASE_URL = "https://staging.crossmint.com/api/unstable";
const PRODUCTION_BASE_URL = "https://www.crossmint.com/api/unstable";
const DEFAULT_INTENT_TTL_SECONDS = 3600;

function asOrderIntent(data: unknown): CrossmintOrderIntent | null {
  if (!isPlainRecord(data)) return null;
  if (typeof data.orderIntentId !== "string" || !Array.isArray(data.rails) || !isPlainRecord(data.amount)) return null;
  return data as unknown as CrossmintOrderIntent;
}

function validateEnvironmentKey(env: CrossmintEnvironment, apiKey: string): string | null {
  if (typeof apiKey !== "string" || apiKey.trim().length === 0) return "Crossmint apiKey must be configured";
  if (env === "staging" && apiKey.startsWith("ck_production_")) return "Refusing staging Crossmint adapter with a production client key";
  if (env === "production" && apiKey.startsWith("ck_staging_")) return "Refusing production Crossmint adapter with a staging client key";
  return null;
}

function railError(detail: string, upstreamStatus?: number, upstreamCode?: string | null): PaymentDenial {
  return {
    ok: false,
    code: "rail_error",
    detail,
    tamper: false,
    ...(upstreamStatus !== undefined ? { upstreamStatus } : {}),
    ...(upstreamCode !== undefined ? { upstreamCode } : {}),
  };
}

function mapHttpError(status: number, data: unknown, secrets: ReadonlyArray<string>): PaymentDenial {
  const err = extractUpstreamError(status, data, secrets);
  return railError(err.detail, status, err.upstreamCode);
}

/** Construct a lazy Mandate-gated Crossmint Agent Cards & Checkouts adapter. */
export function createCrossmintPaymentAdapter(options: CrossmintAdapterOptions): CrossmintPaymentAdapter {
  const environment: CrossmintEnvironment = options.environment ?? "staging";
  const defaultBase = environment === "production" ? PRODUCTION_BASE_URL : STAGING_BASE_URL;
  const baseUrl = normalizeRailBaseUrl(
    options.baseUrl ?? defaultBase,
    options.allowInsecureHttp === true,
    "createCrossmintPaymentAdapter",
  );
  const fetchFn = options.fetch ?? globalThis.fetch;
  const nowFn = options.now ?? (() => Math.floor(Date.now() / 1000));
  const defaultTtl = options.defaultIntentTtlSeconds ?? DEFAULT_INTENT_TTL_SECONDS;
  const configError = validateEnvironmentKey(environment, options.apiKey);

  const misconfigured = (detail: string): PaymentDenial => ({
    ok: false,
    code: "rail_misconfigured",
    detail,
    tamper: false,
  });

  async function buildAuthHeaders(useServerLane: boolean): Promise<
    | { readonly ok: true; readonly headers: Record<string, string>; readonly secrets: ReadonlyArray<string> }
    | { readonly ok: false; readonly denial: PaymentDenial }
  > {
    if (configError !== null) return { ok: false, denial: misconfigured(configError) };
    const originHeader: Record<string, string> = options.origin ? { Origin: options.origin } : {};
    if (useServerLane && options.serverApiKey) {
      if (!options.userId) return { ok: false, denial: misconfigured("Crossmint serverApiKey requires userId") };
      return {
        ok: true,
        headers: { "X-API-KEY": options.serverApiKey, "X-Crossmint-User-Id": options.userId, ...originHeader },
        secrets: [options.apiKey, options.serverApiKey],
      };
    }

    let jwt: string;
    try {
      jwt = await options.getUserJwt();
    } catch (err) {
      const name = err instanceof Error ? err.name : "AuthHookError";
      return { ok: false, denial: misconfigured(`Crossmint custom JWT auth hook failed (${name})`) };
    }
    if (typeof jwt !== "string" || jwt.trim().length === 0) {
      return { ok: false, denial: misconfigured("Crossmint custom JWT auth hook returned empty token") };
    }
    return {
      ok: true,
      headers: { "X-API-KEY": options.apiKey, Authorization: `Bearer ${jwt}`, ...originHeader },
      secrets: [options.apiKey, jwt, ...(options.serverApiKey ? [options.serverApiKey] : [])],
    };
  }

  async function revokeOrderIntentInternal(orderIntentId: string) {
    const encoded = encodePathId(orderIntentId, "orderIntentId");
    if (encoded === null) return { ok: false as const, code: "intent_not_found" as const, detail: "Invalid orderIntentId", tamper: true };
    const auth = await buildAuthHeaders(false);
    if (!auth.ok) return auth.denial;
    const res = await fetchRailJson(fetchFn, `${baseUrl}/order-intents/${encoded}`, { method: "DELETE", headers: auth.headers }, auth.secrets);
    if (!res.ok) return railError(res.detail, res.status);
    if (res.response.status === 404) return { ok: false as const, code: "intent_not_found" as const, detail: "Order intent not found", tamper: false, upstreamStatus: 404 };
    if (!res.response.ok) return mapHttpError(res.response.status, res.response.data, auth.secrets);
    options.gate.stateStore.markResourceClosed(orderIntentId);
    return { ok: true as const, orderIntentId, status: res.response.status };
  }

  let handlerKey: string | undefined;
  const checkoutOps = createCrossmintCheckoutOps({
    baseUrl,
    gate: options.gate,
    fetchFn,
    useServerLane: Boolean(options.serverApiKey),
    configError,
    getHandlerKey: () => handlerKey,
    buildAuthHeaders,
  });

  if (configError === null) {
    handlerKey = options.gate.registerCancelHandler("crossmint", async (resource) => {
      if (resource.kind === "order_intent") {
        const res = await revokeOrderIntentInternal(resource.resourceId);
        return res.ok ? { ok: true, status: res.status } : { ok: false, status: res.upstreamStatus, detail: res.detail };
      }
      if (resource.kind === "checkout_run") {
        const res = await checkoutOps.cancelCheckoutRun(resource.resourceId);
        return res.ok ? { ok: true, status: res.status } : { ok: false, status: res.upstreamStatus, detail: res.detail };
      }
      return { ok: false, detail: `Unsupported Crossmint resource kind ${resource.kind}` };
    });
  }

  return {
    baseUrl,
    environment,
    createOrderIntent: async (input) => {
      if (configError !== null) return misconfigured(configError);
      const authz = await options.gate.authorize({
        rail: "crossmint",
        operation: "create_order_intent",
        amountCents: input.amountCents,
        currency: input.currency,
        ...(input.merchantRef !== undefined ? { merchant: input.merchantRef } : {}),
        credential: input.credential,
        reserveSpend: false,
      });
      if (!authz.ok) return authz;

      let description: string;
      try {
        description = formatMandateDescription(authz.grant, input.summary);
      } catch (err) {
        return { ok: false, code: "invalid_structure", detail: err instanceof Error ? err.message : "Invalid description", tamper: true };
      }
      const auth = await buildAuthHeaders(false);
      if (!auth.ok) return auth.denial;

      const body = {
        paymentMethodId: input.paymentMethodId,
        amount: { value: formatMinorUnits(input.amountCents), currency: input.currency },
        description,
        expiresAt: input.expiresAt ?? new Date((nowFn() + defaultTtl) * 1000).toISOString(),
        ...(input.merchant !== undefined ? { merchant: input.merchant } : {}),
      };
      const res = await fetchRailJson(fetchFn, `${baseUrl}/order-intents`, { method: "POST", headers: auth.headers, body }, auth.secrets);
      if (!res.ok) return railError(res.detail, res.status);
      if (!res.response.ok) return mapHttpError(res.response.status, res.response.data, auth.secrets);
      const intent = asOrderIntent(res.response.data);
      if (intent === null) return railError("Crossmint returned malformed order intent payload", res.response.status);
      options.gate.stateStore.registerResource({
        rail: "crossmint",
        kind: "order_intent",
        resourceId: intent.orderIntentId,
        rootId: authz.grant.rootId,
        chainDigest: authz.grant.chainDigest,
        ...(handlerKey !== undefined ? { handlerKey } : {}),
        amountCents: input.amountCents,
        currency: input.currency,
      });
      return { ok: true, grant: authz.grant, intent, headers: res.response.headers };
    },
    getOrderIntent: async (orderIntentId) => {
      const encoded = encodePathId(orderIntentId, "orderIntentId");
      if (encoded === null) return { ok: false, code: "intent_not_found", detail: "Invalid orderIntentId", tamper: true };
      const auth = await buildAuthHeaders(false);
      if (!auth.ok) return auth.denial;
      const res = await fetchRailJson(fetchFn, `${baseUrl}/order-intents/${encoded}`, { method: "GET", headers: auth.headers }, auth.secrets);
      if (!res.ok) return railError(res.detail, res.status);
      if (res.response.status === 404) return { ok: false, code: "intent_not_found", detail: "Order intent not found", tamper: false, upstreamStatus: 404 };
      if (!res.response.ok) return mapHttpError(res.response.status, res.response.data, auth.secrets);
      const intent = asOrderIntent(res.response.data);
      if (intent === null) return railError("Crossmint returned malformed order intent", res.response.status);
      return { ok: true, intent, headers: res.response.headers };
    },
    mintCredential: async (input) => {
      if (configError !== null) return misconfigured(configError);
      const encoded = encodePathId(input.orderIntentId, "orderIntentId");
      if (encoded === null) return { ok: false, code: "intent_not_found", detail: "Invalid orderIntentId", tamper: true };

      const authz = await options.gate.authorize({
        rail: "crossmint",
        operation: "mint_credential",
        amountCents: input.amountCents,
        currency: input.currency,
        ...(input.merchantRef !== undefined ? { merchant: input.merchantRef } : {}),
        credential: input.credential,
        reserveSpend: true,
        idempotencyKey: input.idempotencyKey,
        idempotencyNamespace: `crossmint:mint:${input.orderIntentId}`,
      });
      if (!authz.ok) return authz;
      const scopedKey = authz.scopedIdempotencyKey!;

      const auth = await buildAuthHeaders(false);
      if (!auth.ok) {
        options.gate.releaseReservation(authz.reservationId);
        options.gate.idempotencyStore.markFailedPreIssuance(scopedKey, auth.denial.code);
        return auth.denial;
      }

      const body = {
        rail: input.rail ?? "agentic-token",
        provider: input.provider ?? "vic",
        amount: { value: formatMinorUnits(input.amountCents), currency: input.currency },
        credential: { format: input.format ?? "card" },
      };
      const res = await fetchRailJson(
        fetchFn,
        `${baseUrl}/order-intents/${encoded}/credentials`,
        { method: "POST", headers: { ...auth.headers, "Idempotency-Key": input.idempotencyKey }, body },
        auth.secrets,
      );
      if (!res.ok) {
        options.gate.idempotencyStore.markUncertain(scopedKey, res.code);
        return railError(res.detail, res.status);
      }
      if (!res.response.ok) {
        const err = extractUpstreamError(res.response.status, res.response.data, auth.secrets);
        if (res.response.status === 409 || err.upstreamCode === "ORDER_INTENT_CREDENTIAL_ALREADY_ISSUED") {
          options.gate.idempotencyStore.markUncertain(scopedKey, "credential_already_issued");
          return { ok: false, code: "credential_already_issued", detail: err.detail, tamper: false, upstreamStatus: res.response.status, upstreamCode: err.upstreamCode };
        }
        if (res.response.status >= 400 && res.response.status < 500) {
          options.gate.releaseReservation(authz.reservationId);
          options.gate.idempotencyStore.markFailedPreIssuance(scopedKey, err.upstreamCode ?? `http_${res.response.status}`);
          const code = err.upstreamCode === "ORDER_INTENT_AMOUNT_EXCEEDED"
            ? "cap_exceeded"
            : res.response.status === 404
              ? "intent_not_found"
              : "rail_error";
          return { ok: false, code, detail: err.detail, tamper: false, upstreamStatus: res.response.status, upstreamCode: err.upstreamCode };
        }
        options.gate.idempotencyStore.markUncertain(scopedKey, err.upstreamCode ?? `http_${res.response.status}`);
        return railError(err.detail, res.response.status, err.upstreamCode);
      }

      const credId = isPlainRecord(res.response.data) && typeof res.response.data.id === "string" ? res.response.data.id : undefined;
      options.gate.idempotencyStore.markIssued(scopedKey, credId);
      const credValue = isPlainRecord(res.response.data) ? res.response.data.credential : res.response.data;
      return {
        ok: true,
        grant: authz.grant,
        minted: { ...(credId !== undefined ? { id: credId } : {}), credential: credValue, raw: res.response.data },
        redacted: redactPaymentValue(res.response.data, auth.secrets),
        idempotencyKey: input.idempotencyKey,
        headers: res.response.headers,
      };
    },
    revokeOrderIntent: revokeOrderIntentInternal,
    ...checkoutOps,
  };
}
