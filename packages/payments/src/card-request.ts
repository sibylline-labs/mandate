/** Normalize processor and ISO 8583:1987 card authorizations, and map decisions to DE39. */

import { parseRef } from "@sibylline-labs/mandate";
import type { CardAuthorizationRequest, CardDeclineCode } from "./card-types.js";
import { redactPaymentText } from "./redact.js";
import { isValidIdempotencyKey } from "./scopes.js";
import { SUPPORTED_PAYMENT_CURRENCIES, type PaymentCurrency } from "./types.js";

const MCC_RE = /^\d{4}$/;
const PURCHASE_MTIS = new Set(["0100", "0101", "0200", "0201"]);
const ISO_4217: Readonly<Record<string, PaymentCurrency>> = { "124": "CAD", "826": "GBP", "840": "USD", "978": "EUR" };
const NAME_MAX_CHARS = 40;

export type ParsedCardRequest =
  | { readonly ok: true; readonly request: CardAuthorizationRequest }
  | { readonly ok: false; readonly code: CardDeclineCode; readonly detail: string };

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const refuse = (code: CardDeclineCode, detail: string): ParsedCardRequest => ({ ok: false, code, detail });
const malformed = (detail: string): ParsedCardRequest => refuse("invalid_authorization_request", detail);

/** Merchant names are attacker-chosen text: keep letters, digits, and plain punctuation only. */
function cleanMerchantName(raw: string): string {
  const plain = raw.replace(/[^\p{L}\p{N} .,'&*#/-]/gu, " ").replace(/ +/g, " ").trim();
  return [...redactPaymentText(plain)].slice(0, NAME_MAX_CHARS).join("");
}

function parseNormalized(raw: Record<string, unknown>): ParsedCardRequest {
  const { authorizationId, amountCents, currency, mcc, merchant, merchantName } = raw;
  if (!isValidIdempotencyKey(authorizationId)) return malformed("authorizationId must be 1..255 safe characters");
  if (typeof amountCents !== "number" || !Number.isSafeInteger(amountCents) || amountCents < 1) {
    return malformed("amountCents must be a positive safe integer");
  }
  if (typeof currency !== "string") return malformed("currency must be an ISO 4217 code");
  const supported = SUPPORTED_PAYMENT_CURRENCIES.find((item) => item === currency);
  if (supported === undefined) return refuse("currency_not_allowed", "Transaction currency is not supported");
  if (typeof mcc !== "string" || !MCC_RE.test(mcc)) return malformed("mcc must be 4 digits");
  if (merchant !== undefined && (typeof merchant !== "string" || parseRef(merchant) === null)) {
    return malformed("merchant must be a canonical mandate ref");
  }
  if (merchantName !== undefined && typeof merchantName !== "string") return malformed("merchantName must be text");
  const name = merchantName === undefined ? "" : cleanMerchantName(merchantName);
  return {
    ok: true,
    request: {
      authorizationId,
      amountCents,
      currency: supported,
      mcc,
      ...(merchant !== undefined ? { merchant } : {}),
      ...(name.length > 0 ? { merchantName: name } : {}),
    },
  };
}

function parseIso8583(mti: unknown, fields: unknown): ParsedCardRequest {
  if (typeof mti !== "string" || !isRecord(fields)) return malformed("ISO 8583 message needs mti and fields");
  const de = (n: number, shape: RegExp): string | null => {
    const value = fields[String(n)];
    return typeof value === "string" && shape.test(value) ? value : null;
  };
  if (!PURCHASE_MTIS.has(mti)) return refuse("unsupported_transaction", "Only authorization and financial requests are supported");
  const processing = de(3, /^\d{6}$/);
  const amount = de(4, /^\d{12}$/);
  const sentAt = de(7, /^\d{10}$/);
  const trace = de(11, /^\d{6}$/);
  const mcc = de(18, MCC_RE);
  const acquirer = de(32, /^\d{1,11}$/);
  const acceptor = de(42, /^[\x20-\x7e]{1,15}$/);
  const currency = de(49, /^\d{3}$/);
  if (
    processing === null || amount === null || sentAt === null || trace === null ||
    mcc === null || acquirer === null || acceptor === null || currency === null
  ) {
    return malformed("ISO 8583 message needs well-formed DE3, 4, 7, 11, 18, 32, 42, and 49");
  }
  if (!processing.startsWith("00")) return refuse("unsupported_transaction", "Only purchases (DE3 00xxxx) are supported");

  // An acceptor ID that no ref can carry is left out, so a merchant-bound mandate declines it.
  const merchant = `card:${acquirer}/${acceptor.trim()}`;
  return parseNormalized({
    authorizationId: `iso:${sentAt}:${trace}:${acquirer}`,
    amountCents: Number(amount),
    currency: ISO_4217[currency] ?? currency,
    mcc,
    ...(parseRef(merchant) !== null ? { merchant } : {}),
    ...(fields["43"] !== undefined ? { merchantName: fields["43"] } : {}),
  });
}

/** Parse an untrusted authorization in either accepted shape. */
export function parseCardRequest(raw: unknown): ParsedCardRequest {
  if (!isRecord(raw)) return malformed("Authorization request must be an object");
  return "mti" in raw ? parseIso8583(raw.mti, raw.fields) : parseNormalized(raw);
}

/** ISO 8583 DE39 response code for a decision. Unlisted codes return `05` (do not honor). */
export function cardResponseCode(code: "approved" | CardDeclineCode): string {
  switch (code) {
    case "approved":
      return "00";
    case "invalid_authorization_request":
      return "30";
    case "expired":
      return "54";
    case "unsupported_transaction":
    case "currency_not_allowed":
    case "merchant_not_allowed":
    case "mcc_not_allowed":
    case "not_covered":
      return "57";
    case "cap_exceeded":
      return "61";
    case "revoked":
      return "62";
    case "exhausted":
      return "65";
    case "hold_unavailable":
      return "91";
    case "hold_conflict":
      return "94";
    default:
      return "05";
  }
}
