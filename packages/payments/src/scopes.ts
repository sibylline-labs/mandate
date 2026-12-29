/**
 * Mandate v1 `payments:spend` scope registry, canonical scope builders,
 * exact integer minor-unit formatting, and bounded Crossmint description encoding.
 *
 * Keeps `@sibylline-labs/mandate` core rail-agnostic while giving payment
 * adapters full `narrows()` monotonic containment across `max`, `currency`,
 * `merchant`, `mcc`, and optional `rail` parameters.
 */

import {
  CORE_MANDATE_REGISTRY,
  decodeRegisteredScope,
  holdsMandateBearer,
  printScope,
  type MandateRegistry,
} from "@sibylline-labs/mandate";
import {
  SUPPORTED_PAYMENT_CURRENCIES,
  type PaymentCurrency,
  type PaymentMandateGrant,
  type PaymentRailKind,
} from "./types.js";

export const PAYMENT_SCOPE_VERB = "payments:spend" as const;
export const CROSSMINT_MAX_DESCRIPTION_CHARS = 10_000;
export const IDEMPOTENCY_KEY_MAX_CHARS = 255;

const IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9._:/-]{1,255}$/;
const MCC_RE = /^\d{4}$/;
const DECIMAL_AMOUNT_RE = /^(\d+)(?:\.(\d{1,2}))?$/;

/** Composed Mandate registry adding `payments:spend` on top of `CORE_MANDATE_REGISTRY`. */
export const PAYMENT_MANDATE_REGISTRY: MandateRegistry = {
  ...CORE_MANDATE_REGISTRY,
  [PAYMENT_SCOPE_VERB]: {
    params: {
      max: { type: "int", required: true, min: 1, max: Number.MAX_SAFE_INTEGER },
      currency: { type: "set", required: true, values: [...SUPPORTED_PAYMENT_CURRENCIES] },
      merchant: { type: "ref", required: false },
      mcc: { type: "set", required: false },
      rail: { type: "set", required: false, values: ["agentcard", "crossmint"] },
    },
    role_eligible: false,
    enforcement_locus: "server",
    move_grace: null,
    internal: false,
    defaults: {},
    template: "Spend up to {max} minor units in {currency}",
  },
};

export interface BuildPaymentScopeInput {
  readonly maxCents: number;
  readonly currency: PaymentCurrency | ReadonlyArray<PaymentCurrency>;
  readonly merchant?: string;
  /** ISO 18245 merchant category codes the draw is limited to (4 digits each). */
  readonly mcc?: string | ReadonlyArray<string>;
  readonly rail?: PaymentRailKind | ReadonlyArray<PaymentRailKind>;
}

/** Build a canonical `mandate:payments:spend?...` scope URI (keys code-point sorted). */
export function buildPaymentScope(input: BuildPaymentScopeInput): string {
  if (!Number.isSafeInteger(input.maxCents) || input.maxCents < 1) {
    throw new TypeError("buildPaymentScope: maxCents must be a positive safe integer");
  }
  const currencies = Array.isArray(input.currency) ? [...input.currency] : [input.currency];
  if (currencies.length === 0) {
    throw new TypeError("buildPaymentScope: currency must be non-empty");
  }
  const sortedCurrencies = [...new Set(currencies.map((c) => c.trim().toUpperCase()))].sort();
  const params: Array<[string, string]> = [
    ["currency", sortedCurrencies.join(",")],
    ["max", String(input.maxCents)],
  ];
  if (input.merchant !== undefined && input.merchant.trim().length > 0) {
    params.push(["merchant", input.merchant.trim()]);
  }
  if (input.mcc !== undefined) {
    const codes = [...new Set(typeof input.mcc === "string" ? [input.mcc] : input.mcc)].sort();
    if (codes.length === 0 || !codes.every((code) => MCC_RE.test(code))) {
      throw new TypeError("buildPaymentScope: mcc must be one or more 4-digit merchant category codes");
    }
    params.push(["mcc", codes.join(",")]);
  }
  if (input.rail !== undefined) {
    const rails = Array.isArray(input.rail) ? [...input.rail] : [input.rail];
    const sortedRails = [...new Set(rails)].sort();
    if (sortedRails.length > 0) {
      params.push(["rail", sortedRails.join(",")]);
    }
  }
  return printScope({ domain: "payments", action: "spend", params });
}

/** Extract the integer `max` ceiling from a canonical `payments:spend` scope literal. */
export function parsePaymentScopeMax(
  scope: string,
  registry: MandateRegistry = PAYMENT_MANDATE_REGISTRY,
): number | null {
  const decoded = decodeRegisteredScope(scope, registry);
  if (decoded === null || decoded.verb !== PAYMENT_SCOPE_VERB) return null;
  const raw = decoded.params.get("max");
  if (raw === undefined) return null;
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed >= 1 ? parsed : null;
}

/** Validate an `Idempotency-Key` header against contract length/charset/bearer rules. */
export function isValidIdempotencyKey(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length >= 1 &&
    value.length <= IDEMPOTENCY_KEY_MAX_CHARS &&
    IDEMPOTENCY_KEY_RE.test(value) &&
    !holdsMandateBearer(value)
  );
}

/** Format positive minor-unit integer cents as a fixed 2-decimal string (e.g. `1500` -> `"15.00"`). */
export function formatMinorUnits(amountCents: number): string {
  if (!Number.isSafeInteger(amountCents) || amountCents < 0) {
    throw new TypeError("formatMinorUnits: amountCents must be a non-negative safe integer");
  }
  const major = Math.floor(amountCents / 100);
  const minor = String(amountCents % 100).padStart(2, "0");
  return `${major}.${minor}`;
}

/** Parse a 2-decimal currency string (e.g. `"12.98"`) into exact integer minor units (`1298`), or `null`. */
export function parseMinorUnits(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const match = DECIMAL_AMOUNT_RE.exec(value.trim());
  if (match === null) return null;
  const major = Number(match[1]);
  const frac = (match[2] ?? "").padEnd(2, "0");
  const minor = Number(frac);
  const total = major * 100 + minor;
  return Number.isSafeInteger(total) && total >= 0 ? total : null;
}

/**
 * Format a Crossmint `description` carrying the verified Mandate digest and scope.
 * Crossmint rejects extra top-level metadata fields (`additionalProperties: false`)
 * and stores `description` byte-identical up to 10,000 characters.
 */
export function formatMandateDescription(
  grant: Pick<PaymentMandateGrant, "rootId" | "chainDigest" | "scope">,
  summary?: string,
): string {
  const prefix = `Mandate ${grant.chainDigest} (root=${grant.rootId}, scope=${grant.scope})`;
  const cleanSummary = summary?.trim() ?? "";
  if (cleanSummary.length === 0) {
    if (prefix.length > CROSSMINT_MAX_DESCRIPTION_CHARS) {
      throw new RangeError("Mandate description exceeds Crossmint 10,000-char contract maximum");
    }
    return prefix;
  }
  if (holdsMandateBearer(cleanSummary)) {
    throw new TypeError("Mandate description summary must not contain bearer tokens");
  }
  const full = `${prefix} | ${cleanSummary}`;
  if (full.length > CROSSMINT_MAX_DESCRIPTION_CHARS) {
    throw new RangeError(
      `Mandate description length ${full.length} exceeds Crossmint ${CROSSMINT_MAX_DESCRIPTION_CHARS}-char limit`,
    );
  }
  return full;
}
