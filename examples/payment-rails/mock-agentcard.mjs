/**
 * Deterministic in-process Fetch mock for AgentCard `/api/v2` endpoints.
 * Mirrors OAuth2 client_credentials, /api/v2, /company_wallet, /cards (sync + 202 async),
 * /credentials, /close, and /test_charge semantics.
 */

function json(body, status = 200, extraHeaders = {}) {
  return new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: body === null ? extraHeaders : { "content-type": "application/json", ...extraHeaders },
  });
}

function normalizeControls(raw) {
  if (!raw || typeof raw !== "object") return undefined;
  return {
    per_authorization_cents: raw.per_authorization_cents ?? null,
    limits: Array.isArray(raw.limits) ? raw.limits : [],
    allowed_mccs: raw.allowed_mccs ?? null,
    blocked_mccs: raw.blocked_mccs ?? null,
  };
}

/** Create an in-process mock Fetch simulating AgentCard `/api/v2` endpoints. */
export function createMockAgentCardRail(options = {}) {
  const cards = new Map();
  const byIdemKey = new Map();
  const pendingAsyncKeys = new Set(options.asyncFundingKeys ?? []);
  const inFlightKeys = new Set(options.inFlightKeys ?? []);
  const calls = [];
  const wallet = {
    object: "company_wallet",
    livemode: false,
    balance_cents: options.initialWalletCents ?? 100_000,
    committed_cents: 0,
    available_cents: options.initialWalletCents ?? 100_000,
    flow_of_funds: "company",
    default_funds_source: "company_flow",
  };
  let seq = 0;
  let tokenSeq = 0;

  const fetch = async (input, init = {}) => {
    const url = new URL(typeof input === "string" ? input : input.url);
    const method = (init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers ?? {});
    const rawBody = typeof init.body === "string" ? init.body : "";
    const isForm = headers.get("content-type")?.includes("application/x-www-form-urlencoded");
    const body = rawBody.length > 0 ? (isForm ? Object.fromEntries(new URLSearchParams(rawBody)) : JSON.parse(rawBody)) : null;
    calls.push({ method, path: url.pathname, query: url.search, headers: Object.fromEntries(headers.entries()), body });

    if (method === "POST" && url.pathname === "/api/v2/oauth/token") {
      if (body?.grant_type !== "client_credentials") {
        return json({ error: "unsupported_grant_type", error_description: "Only grant_type=client_credentials is supported" }, 400);
      }
      if (!body?.client_id || !body?.client_secret || body.client_secret === options.rejectSecret) {
        return json({ error: "invalid_client", error_description: "Unknown client or bad credentials" }, 401);
      }
      tokenSeq += 1;
      return json({
        access_token: `ac_v2_mock_tok_${tokenSeq}_secret`,
        token_type: "Bearer",
        expires_in: options.tokenTtlSeconds ?? 3600,
        scope: "api",
      }, 200);
    }

    if (!headers.get("authorization")?.startsWith("Bearer ")) {
      return json({ error: { code: "unauthorized", message: "Missing bearer token" } }, 401);
    }

    if (method === "GET" && url.pathname === "/api/v2") {
      return json({ object: "api_v2", organization_id: "org_mock_1", test_mode: true, mode: "sandbox" }, 200);
    }

    if (method === "GET" && url.pathname === "/api/v2/company_wallet") {
      return json({ ...wallet }, 200);
    }

    if (method === "POST" && url.pathname === "/api/v2/company_wallet/test_fund") {
      const add = Number(body?.amount_cents);
      if (!Number.isInteger(add) || add < 1 || add > 10_000_000) {
        return json({ error: { code: "invalid_request", message: "amount_cents must be 1..10000000" } }, 400);
      }
      wallet.balance_cents += add;
      wallet.available_cents += add;
      return json({ ...wallet }, 200);
    }

    if (method === "GET" && url.pathname === "/api/v2/cards") {
      const userIdFilter = url.searchParams.get("user_id");
      const statusFilter = url.searchParams.get("status");
      const limit = Number(url.searchParams.get("limit") ?? "50");
      const cursor = url.searchParams.get("cursor");
      let list = [...cards.values()].reverse();
      if (userIdFilter) list = list.filter((c) => c.user_id === userIdFilter);
      if (statusFilter) list = list.filter((c) => c.status === statusFilter);
      const start = cursor ? Math.max(0, list.findIndex((c) => c.id === cursor) + 1) : 0;
      const page = list.slice(start, start + limit);
      const hasMore = start + limit < list.length;
      return json({ object: "list", data: page, cursor: hasMore && page.length > 0 ? page[page.length - 1].id : null, has_more: hasMore }, 200);
    }

    if (method === "POST" && url.pathname === "/api/v2/cards") {
      const idemKey = headers.get("idempotency-key");
      const serialized = JSON.stringify(body ?? {});
      if (idemKey && inFlightKeys.has(idemKey)) {
        return json({ error: { code: "idempotency_key_in_flight", message: "A request with this key is still being answered." } }, 409);
      }
      if (idemKey && byIdemKey.has(idemKey)) {
        const prev = byIdemKey.get(idemKey);
        if (prev.serialized !== serialized) {
          return json({ error: { code: "idempotency_key_reused", message: "Idempotency-Key was already used for a different request." } }, 422);
        }
        return json(cards.get(prev.cardId), 201, { "idempotent-replayed": "true" });
      }
      if (typeof body?.user_id !== "string" || body.user_id.trim().length === 0) {
        return json({ error: { code: "invalid_request", message: "user_id is required" } }, 400);
      }
      const amountCents = Number(body?.amount_cents);
      if (!Number.isInteger(amountCents) || amountCents < 100) {
        return json({ error: { code: "invalid_request", message: "amount_cents must be >= 100" } }, 400);
      }
      if (body?.spending_controls?.allowed_mccs && body?.spending_controls?.blocked_mccs) {
        return json({ error: { code: "spending_controls_conflict", message: "allowed_mccs and blocked_mccs cannot both be set" } }, 400);
      }
      if (idemKey && pendingAsyncKeys.has(idemKey)) {
        pendingAsyncKeys.delete(idemKey);
        seq += 1;
        return json({ object: "card_funding", status: "funding_in_progress", transfer_id: `owt_mock_${seq}`, retry_after_seconds: 1, message: "Funding in progress." }, 202);
      }

      seq += 1;
      const id = `card_mock_${seq}`;
      const card = {
        object: "card",
        id,
        status: "open",
        type: body?.type ?? "single_use",
        spend_limit_cents: amountCents,
        balance_cents: amountCents,
        ...(body?.spending_controls ? { spending_controls: normalizeControls(body.spending_controls) } : {}),
        last4: "4242",
        expiry: "12/29",
        user_id: body.user_id,
        cardholder_name: "Mandate Sandbox User",
        billing_address: "100 Main St, San Francisco, CA 94105",
        funds_source: "company_flow",
        transfer_id: `owt_mock_${seq}`,
        ...(body?.expires_at ? { card_expires_at: body.expires_at } : {}),
        created_at: new Date().toISOString(),
      };
      cards.set(id, card);
      if (idemKey) byIdemKey.set(idemKey, { cardId: id, serialized });
      return json(card, 201);
    }

    const credsMatch = /^\/api\/v2\/cards\/([^/]+)\/credentials$/.exec(url.pathname);
    if (credsMatch && method === "GET") {
      const card = cards.get(decodeURIComponent(credsMatch[1]));
      if (!card) return json({ error: { code: "card_not_found", message: "Card not found" } }, 404);
      if (card.status === "closed") return json({ error: { code: "card_closed", message: "Card is closed" } }, 410);
      return json({
        object: "card_credentials",
        id: card.id,
        number: "4242424242424242",
        exp_month: "12",
        exp_year: "2029",
        cvc: "321",
        last4: card.last4,
        cardholder_name: card.cardholder_name,
        billing_address: card.billing_address,
      }, 200);
    }

    const closeMatch = /^\/api\/v2\/cards\/([^/]+)\/close$/.exec(url.pathname);
    if (closeMatch && method === "POST") {
      const card = cards.get(decodeURIComponent(closeMatch[1]));
      if (!card) return json({ error: { code: "card_not_found", message: "Card not found" } }, 404);
      card.status = "closed";
      card.balance_cents = 0;
      card.closed_reason = "canceled";
      return json(card, 200);
    }

    const chargeMatch = /^\/api\/v2\/cards\/([^/]+)\/test_charge$/.exec(url.pathname);
    if (chargeMatch && method === "POST") {
      const card = cards.get(decodeURIComponent(chargeMatch[1]));
      if (!card) return json({ error: { code: "card_not_found", message: "Card not found" } }, 404);
      if (card.status !== "open") return json({ error: { code: "card_not_open", message: "Card is not open" } }, 409);
      const chargeCents = body?.amount_cents ?? Math.min(675, card.balance_cents);
      if (chargeCents > card.balance_cents) return json({ error: { code: "amount_exceeds_balance", message: "Insufficient card balance" } }, 422);
      card.balance_cents -= chargeCents;
      if (card.type === "single_use") {
        card.status = "closed";
        card.closed_reason = "used";
      }
      seq += 1;
      return json({
        object: "test_transaction",
        id: `txn_mock_${seq}`,
        card_id: card.id,
        amount_cents: chargeCents,
        merchant: body?.merchant ?? "Sandbox Merchant",
        mcc: body?.mcc ?? "5812",
        status: "cleared",
        simulated: true,
        events: ["transaction.authorized", "transaction.cleared"],
        card,
      }, 201);
    }

    const cardMatch = /^\/api\/v2\/cards\/([^/]+)$/.exec(url.pathname);
    if (cardMatch && method === "GET") {
      const card = cards.get(decodeURIComponent(cardMatch[1]));
      if (!card) return json({ error: { code: "card_not_found", message: "Card not found" } }, 404);
      return json(card, 200);
    }

    return json({ error: { code: "not_found", message: `Unhandled mock AgentCard route ${method} ${url.pathname}` } }, 404);
  };

  return { fetch, calls, cards, wallet };
}
