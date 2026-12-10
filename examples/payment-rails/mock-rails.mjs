/**
 * Deterministic in-process Fetch mocks for Crossmint Agent Cards/Checkouts and
 * AgentCard virtual cards, mirroring real upstream wire semantics and error codes.
 *
 * Used by `--mode mock` (zero external accounts) to prove exact call counts,
 * fail-closed refusals before touching either rail, idempotency replay 409s,
 * and cascading `DELETE` cancellations on root revocation.
 */

import { formatMinorUnits, parseMinorUnits } from "@sibylline-labs/mandate-payments";

const ALLOWED_INTENT_KEYS = new Set(["paymentMethodId", "amount", "description", "expiresAt", "merchant"]);

function json(body, status = 200) {
  return new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: body === null ? {} : { "content-type": "application/json" },
  });
}

/** Create an in-process mock Fetch simulating Crossmint `/api/unstable` endpoints. */
export function createMockCrossmintRail(options = {}) {
  const intents = new Map();
  const credentialsByIdemKey = new Map();
  const checkouts = new Map();
  const calls = [];
  let seq = 0;

  const fetch = async (input, init = {}) => {
    const url = new URL(typeof input === "string" ? input : input.url);
    const method = (init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers ?? {});
    const body = typeof init.body === "string" && init.body.length > 0 ? JSON.parse(init.body) : null;
    calls.push({ method, path: url.pathname, headers: Object.fromEntries(headers.entries()), body });

    if (!headers.get("x-api-key")) return json({ code: "UNAUTHORIZED", message: "Missing X-API-KEY" }, 401);
    if (options.verifyUserJwt && headers.get("authorization")?.startsWith("Bearer ")) {
      const jwt = headers.get("authorization").slice("Bearer ".length);
      const claims = await options.verifyUserJwt(jwt);
      if (!claims) return json({ code: "INVALID_JWT", message: "RS256 user JWT failed JWKS verification" }, 401);
    }

    if (method === "GET" && url.pathname.endsWith("/payment-methods")) {
      return json({
        data: [{ paymentMethodId: "pm_visa_4242", type: "card", status: "active", card: { brand: "visa", last4: "4242" } }],
      }, 200);
    }

    if (method === "POST" && url.pathname.endsWith("/order-intents")) {
      for (const key of Object.keys(body ?? {})) {
        if (!ALLOWED_INTENT_KEYS.has(key)) {
          return json({ code: "BAD_REQUEST", message: `Unrecognized key: "${key}"` }, 400);
        }
      }
      const totalCents = parseMinorUnits(body?.amount?.value);
      if (totalCents === null || totalCents < 1) return json({ code: "BAD_REQUEST", message: "Invalid amount" }, 400);
      seq += 1;
      const orderIntentId = `oi_mock_${seq}`;
      const record = {
        orderIntentId,
        paymentMethodId: body.paymentMethodId,
        status: "active",
        totalCents,
        spentCents: 0,
        currency: body.amount.currency,
        description: body.description,
        merchant: body.merchant,
        expiresAt: body.expiresAt,
        rails: [{ rail: "agentic-token", provider: "vic", status: "active", credentialFormats: ["card", "network-token"] }],
      };
      intents.set(orderIntentId, record);
      return json(toIntentDto(record), 201);
    }

    const intentMatch = /\/order-intents\/([^/]+)$/.exec(url.pathname);
    if (intentMatch) {
      const id = decodeURIComponent(intentMatch[1]);
      const record = intents.get(id);
      if (!record) return json({ code: "NOT_FOUND", message: "Order intent not found" }, 404);
      if (method === "GET") return json(toIntentDto(record), 200);
      if (method === "DELETE") {
        record.status = "cancelled";
        return json(null, 204);
      }
    }

    const credMatch = /\/order-intents\/([^/]+)\/credentials$/.exec(url.pathname);
    if (credMatch && method === "POST") {
      const id = decodeURIComponent(credMatch[1]);
      const record = intents.get(id);
      if (!record) return json({ code: "NOT_FOUND", message: "Order intent not found" }, 404);
      if (record.status !== "active") {
        return json({ code: "ORDER_INTENT_NOT_ACTIVE", message: "Order intent is cancelled" }, 400);
      }
      const idemKey = headers.get("idempotency-key");
      if (idemKey && credentialsByIdemKey.has(`${id}:${idemKey}`)) {
        return json(
          { code: "ORDER_INTENT_CREDENTIAL_ALREADY_ISSUED", message: "Credential payloads are returned once." },
          409,
        );
      }
      const reqCents = parseMinorUnits(body?.amount?.value);
      if (reqCents === null || record.spentCents + reqCents > record.totalCents) {
        return json({ code: "ORDER_INTENT_AMOUNT_EXCEEDED", message: "Requested amount exceeds remaining allowance" }, 400);
      }
      record.spentCents += reqCents;
      seq += 1;
      const credId = `cred_mock_${seq}`;
      if (idemKey) credentialsByIdemKey.set(`${id}:${idemKey}`, credId);
      return json(
        {
          id: credId,
          orderIntentId: id,
          amount: body.amount,
          credential: {
            format: body?.credential?.format ?? "card",
            number: "4000001000004242",
            expirationMonth: "12",
            expirationYear: "2029",
            cvc: "731",
          },
        },
        201,
      );
    }

    if (method === "POST" && url.pathname.endsWith("/agent-checkouts")) {
      seq += 1;
      const runId = `run_mock_${seq}`;
      const run = { runId, status: "running", revision: 1, constraints: body?.constraints ?? null };
      checkouts.set(runId, run);
      return json(run, 201);
    }

    const messagesMatch = /\/agent-checkouts\/([^/]+)\/messages$/.exec(url.pathname);
    if (messagesMatch) {
      const runId = decodeURIComponent(messagesMatch[1]);
      const run = checkouts.get(runId);
      if (!run) return json({ code: "NOT_FOUND", message: "Run not found" }, 404);
      if (method === "GET") {
        return json({ data: run.messages ?? [] }, 200);
      }
      if (method === "POST") {
        run.messages = [...(run.messages ?? []), { id: body?.id ?? "msg_1", role: "user", parts: body?.parts ?? [] }];
        return json({ status: "accepted", messageId: body?.id ?? "msg_1" }, 202);
      }
    }

    const cancelRunMatch = /\/agent-checkouts\/([^/]+)\/cancel$/.exec(url.pathname);
    if (cancelRunMatch && method === "POST") {
      const runId = decodeURIComponent(cancelRunMatch[1]);
      const run = checkouts.get(runId);
      if (!run) return json({ code: "NOT_FOUND", message: "Run not found" }, 404);
      run.status = "cancelled";
      return json(run, 200);
    }

    return json({ code: "NOT_FOUND", message: `Unhandled mock Crossmint route ${method} ${url.pathname}` }, 404);
  };

  return { fetch, calls, intents, checkouts };
}

function toIntentDto(record) {
  return {
    orderIntentId: record.orderIntentId,
    paymentMethodId: record.paymentMethodId,
    status: record.status,
    amount: {
      total: formatMinorUnits(record.totalCents),
      spent: formatMinorUnits(record.spentCents),
      reserved: "0.00",
      available: formatMinorUnits(record.totalCents - record.spentCents),
      currency: record.currency,
    },
    description: record.description,
    ...(record.merchant ? { merchant: record.merchant } : {}),
    rails: record.rails,
    expiresAt: record.expiresAt,
  };
}

/** Create an in-process mock Fetch simulating AgentCard `/api/v1/cards` endpoints. */
export function createMockAgentCardRail() {
  const cards = new Map();
  const byIdemKey = new Map();
  const calls = [];
  let seq = 0;

  const fetch = async (input, init = {}) => {
    const url = new URL(typeof input === "string" ? input : input.url);
    const method = (init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers ?? {});
    const body = typeof init.body === "string" && init.body.length > 0 ? JSON.parse(init.body) : null;
    calls.push({ method, path: url.pathname, headers: Object.fromEntries(headers.entries()), body });

    if (!headers.get("authorization")?.startsWith("Bearer ")) {
      return json({ error: { code: "unauthorized", message: "Missing bearer token" } }, 401);
    }

    if (method === "POST" && url.pathname === "/api/v1/cards") {
      const idemKey = headers.get("idempotency-key");
      if (idemKey && byIdemKey.has(idemKey)) {
        return json({ error: { code: "idempotency_conflict", message: "Card already issued for key" } }, 409);
      }
      const amountCents = Number(body?.amountCents);
      if (!Number.isInteger(amountCents) || amountCents < 100) {
        return json({ error: { code: "invalid_amount", message: "amountCents must be >= 100" } }, 400);
      }
      seq += 1;
      const id = `card_mock_${seq}`;
      const card = {
        id,
        ...(body?.cardholderId ? { cardholderId: body.cardholderId } : {}),
        last4: "4242",
        expiry: "12/29",
        spendLimitCents: amountCents,
        balanceCents: amountCents,
        status: "OPEN",
        createdAt: new Date().toISOString(),
      };
      cards.set(id, card);
      if (idemKey) byIdemKey.set(idemKey, id);
      return json(card, 201);
    }

    const detailsMatch = /^\/api\/v1\/cards\/([^/]+)\/details$/.exec(url.pathname);
    if (detailsMatch && method === "GET") {
      const card = cards.get(decodeURIComponent(detailsMatch[1]));
      if (!card) return json({ error: { code: "not_found", message: "Card not found" } }, 404);
      return json({ ...card, pan: "4242424242424242", cvv: "321" }, 200);
    }

    const cardMatch = /^\/api\/v1\/cards\/([^/]+)$/.exec(url.pathname);
    if (cardMatch) {
      const card = cards.get(decodeURIComponent(cardMatch[1]));
      if (!card) return json({ error: { code: "not_found", message: "Card not found" } }, 404);
      if (method === "GET") return json(card, 200);
      if (method === "DELETE") {
        card.status = "CLOSED";
        card.balanceCents = 0;
        return json({ id: card.id, status: "CLOSED" }, 200);
      }
    }

    return json({ error: { code: "not_found", message: `Unhandled mock AgentCard route ${method} ${url.pathname}` } }, 404);
  };

  return { fetch, calls, cards };
}
