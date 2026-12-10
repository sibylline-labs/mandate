import type { SqlReader } from "apps";
import {
  createAgentCardPaymentAdapter,
  createCrossmintPaymentAdapter,
  createRs256JwtAuthProvider,
  hasPendingCvcRecollection,
  parsePaymentScopeMax,
  type AgentCardPaymentAdapter,
  type CrossmintEnvironment,
  type CrossmintOrderIntent,
  type CrossmintPaymentAdapter,
  type FetchLike,
  type PaymentCurrency,
  type PaymentGate,
} from "@sibylline-labs/mandate-payments";
import type { AgentCardAccount, CrossmintAccount } from "./accounts.js";
import type { ActiveMandateRow } from "./config.js";
import type { JsonValue } from "./schema.js";
import { MANDATE_PAY_REGISTRY } from "./scopes.js";

export function asJson(value: unknown): JsonValue {
  return value as JsonValue;
}

export function checkPmPendingCvc(raw: unknown): boolean {
  if (typeof raw !== "object" || raw === null) return false;
  const candidate = raw as { rails?: unknown };
  if (Array.isArray(candidate.rails)) {
    return hasPendingCvcRecollection({ rails: candidate.rails as CrossmintOrderIntent["rails"] });
  }
  return false;
}

export function toCurrency(raw: string): PaymentCurrency {
  const up = raw.trim().toUpperCase();
  if (up === "CAD" || up === "EUR" || up === "GBP" || up === "USD") return up;
  return "USD";
}

export function parsePrivateJwk(rawJson: string): JsonWebKey {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error("Crossmint jwtPrivateJwk is not valid JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Crossmint jwtPrivateJwk must be a JWK JSON object");
  }
  return parsed as JsonWebKey;
}

export function normalizeCrossmintEnv(raw: string | undefined): CrossmintEnvironment {
  return raw?.trim().toLowerCase() === "staging" ? "staging" : "production";
}

export function createCrossmintAdapterForAccount(
  account: CrossmintAccount,
  gate: PaymentGate,
  buyerId: string,
  fetchFn: FetchLike,
  originDefault: string,
): { readonly adapter: CrossmintPaymentAdapter; readonly mintBuyerJwt: () => Promise<string> } {
  const jwk = parsePrivateJwk(account.fields.jwtPrivateJwk);
  const jwtProvider = createRs256JwtAuthProvider({
    issuer: account.fields.jwtIssuer.trim(),
    kid: account.fields.jwtKid.trim(),
    privateKey: jwk,
    subject: buyerId,
    ttlSeconds: 900,
  });
  const mintBuyerJwt = () => jwtProvider.getUserJwt({ subject: buyerId });
  const env = normalizeCrossmintEnv(account.fields.environment);
  const adapter = createCrossmintPaymentAdapter({
    gate,
    apiKey: account.fields.clientApiKey.trim(),
    environment: env,
    origin: account.fields.origin?.trim() || originDefault,
    getUserJwt: mintBuyerJwt,
    ...(account.fields.serverApiKey?.trim() ? { serverApiKey: account.fields.serverApiKey.trim() } : {}),
    userId: buyerId,
    fetch: fetchFn,
  });
  return { adapter, mintBuyerJwt };
}

export function createAgentCardAdapterForAccount(
  account: AgentCardAccount,
  gate: PaymentGate,
  fetchFn: FetchLike,
): AgentCardPaymentAdapter {
  return createAgentCardPaymentAdapter({
    gate,
    clientId: account.fields.clientId.trim(),
    clientSecret: account.fields.clientSecret.trim(),
    defaultUserId: account.fields.userId.trim(),
    fetch: fetchFn,
  });
}

export function extractSpendBounds(scopes: ReadonlyArray<string>): { maxCents: number; currency: string } {
  let maxCents = 0;
  let currency = "GBP";
  for (const s of scopes) {
    const cap = parsePaymentScopeMax(s, MANDATE_PAY_REGISTRY);
    if (cap !== null && cap > maxCents) {
      maxCents = cap;
      const curMatch = /[?&]currency=([A-Z,]+)/.exec(s);
      if (curMatch?.[1]) currency = curMatch[1].split(",")[0]!;
    }
  }
  return { maxCents, currency };
}

export function resolveProofBundle(
  sql: SqlReader,
  opts: {
    readonly proofJson?: string;
    readonly mandateId?: string;
    readonly buyerId: string;
    readonly preferScopePrefix?: string;
  },
): { readonly proof: unknown; readonly row?: ActiveMandateRow } | null {
  if (opts.proofJson && opts.proofJson.trim().length > 0) {
    try {
      return { proof: JSON.parse(opts.proofJson) };
    } catch {
      return { proof: opts.proofJson };
    }
  }
  if (opts.mandateId && opts.mandateId.trim().length > 0) {
    const row = sql
      .exec<ActiveMandateRow>("SELECT * FROM active_mandates WHERE id = ?", opts.mandateId.trim())
      .toArray()[0];
    if (!row) return null;
    try {
      return { proof: JSON.parse(row.proof_json), row };
    } catch {
      return null;
    }
  }
  const rows = sql
    .exec<ActiveMandateRow>(
      "SELECT * FROM active_mandates WHERE buyer_id = ? AND revoked_at IS NULL ORDER BY kind DESC, created_at DESC LIMIT 20",
      opts.buyerId,
    )
    .toArray();
  const fallbackRows =
    rows.length > 0
      ? rows
      : sql
          .exec<ActiveMandateRow>(
            "SELECT * FROM active_mandates WHERE revoked_at IS NULL ORDER BY kind DESC, created_at DESC LIMIT 20",
          )
          .toArray();

  for (const row of fallbackRows) {
    if (opts.preferScopePrefix && !row.scopes_json.includes(opts.preferScopePrefix)) continue;
    try {
      return { proof: JSON.parse(row.proof_json), row };
    } catch {
      continue;
    }
  }
  const first = fallbackRows[0];
  if (!first) return null;
  try {
    return { proof: JSON.parse(first.proof_json), row: first };
  } catch {
    return null;
  }
}
