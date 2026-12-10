/**
 * PCI card-material, auth-secret, and Mandate-bearer redaction for payment rails.
 *
 * Pure ES2022 (zero I/O, zero Node built-ins):
 *  - Card numbers, CVCs, cryptograms, and tokens become `{ masked: true, len, last4 }`
 *    with `last4: null` when length < 12 (so a 3-digit CVC never leaks).
 *  - API keys, JWTs, Authorization headers, and Mandate `mnd_`/`mct_` bearers become `"[REDACTED]"`.
 *  - Luhn-valid digit runs inside free-text strings are replaced with `"[REDACTED]"`.
 */

import { redactSecrets } from "@sibylline-labs/mandate";

export interface MaskedPaymentSecret {
  readonly masked: true;
  readonly len: number;
  readonly last4: string | null;
}

export const REDACTED_VALUE = "[REDACTED]" as const;

const MASKED_KEYS = new Set([
  "number",
  "pan",
  "cardnumber",
  "cvc",
  "cvc2",
  "cvv",
  "securitycode",
  "cryptogram",
  "token",
  "networktoken",
]);

const SECRET_KEYS = new Set([
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "publicapikey",
  "apikey",
  "xapikey",
  "serverapikey",
  "clientsecret",
  "jwt",
  "authorization",
  "secret",
  "password",
  "mandatehandle",
  "claimtoken",
]);

const DROPPED_HEADERS = new Set([
  "authorization",
  "x-api-key",
  "x-mandate",
  "x-mandate-proof",
  "x-mandate-pop",
  "mandate-claim-token",
]);

const JWT_SHAPE = /\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
const CARD_RUN = /\b\d(?:[ -]?\d){12,18}\b/g;
const LAST4_MIN_LEN = 12;

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[_-]/g, "");
}

function luhnValid(digits: string): boolean {
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return digits.length >= 13 && sum % 10 === 0;
}

function looksLikeJwt(text: string): boolean {
  const parts = text.split(".");
  if (parts.length !== 3) return false;
  return parts.every((part) => /^[A-Za-z0-9_-]{10,}$/.test(part));
}

function maskScalar(value: unknown): MaskedPaymentSecret | typeof REDACTED_VALUE {
  const text = typeof value === "string" ? value : String(value);
  if (looksLikeJwt(text)) return REDACTED_VALUE;
  return {
    masked: true,
    len: text.length,
    last4: text.length >= LAST4_MIN_LEN ? text.slice(-4) : null,
  };
}

/** Redact exact secrets, Mandate bearers, JWT shapes, and Luhn-valid card numbers from text. */
export function redactPaymentText(text: string, exactSecrets: ReadonlyArray<string> = []): string {
  const withoutSecrets = redactSecrets(text, exactSecrets);
  const withoutJwt = withoutSecrets.replace(JWT_SHAPE, (candidate: string) =>
    looksLikeJwt(candidate) ? REDACTED_VALUE : candidate,
  );
  return withoutJwt.replace(CARD_RUN, (run: string) =>
    luhnValid(run.replace(/\D/g, "")) ? REDACTED_VALUE : run,
  );
}

function walkValue(
  value: unknown,
  secrets: ReadonlyArray<string>,
  parentKey: string | undefined,
  currentKey: string | undefined,
): unknown {
  if (typeof value === "string") {
    if (parentKey === "credential" && currentKey === "value") {
      return maskScalar(value);
    }
    return redactPaymentText(value, secrets);
  }
  if (Array.isArray(value)) {
    const nextParent = currentKey === undefined ? undefined : normalizeKey(currentKey);
    return value.map((item) => walkValue(item, secrets, nextParent, undefined));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    const nextParent = currentKey === undefined ? undefined : normalizeKey(currentKey);
    for (const [k, v] of Object.entries(value)) {
      const normalized = normalizeKey(k);
      const isScalar = v !== null && typeof v !== "object";
      if (SECRET_KEYS.has(normalized) && isScalar) {
        out[k] = REDACTED_VALUE;
      } else if (MASKED_KEYS.has(normalized) && isScalar) {
        out[k] = maskScalar(v);
      } else {
        out[k] = walkValue(v, secrets, nextParent, k);
      }
    }
    return out;
  }
  return value;
}

/** Deep-redact any payment request/response object or string before logging or display. */
export function redactPaymentValue(value: unknown, exactSecrets: ReadonlyArray<string> = []): unknown {
  return walkValue(value, exactSecrets, undefined, undefined);
}

/** Drop authentication, API key, and Mandate credential headers (case-insensitive). */
export function redactPaymentHeaders(headers: Readonly<Record<string, string>>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (!DROPPED_HEADERS.has(name.toLowerCase())) {
      out[name] = value;
    }
  }
  return out;
}
