/** Signed, human-readable receipts for JIT card decisions (`mandate-card-receipt+jws`). */

import {
  signCompactEs256Jws,
  verifyCompactEs256Jws,
  type P256PublicJwk,
  type VerifyJwsResult,
} from "@sibylline-labs/mandate";
import type { CardDeclineCode, CardReceiptPayload } from "./card-types.js";
import { formatMinorUnits, parsePaymentScopeMax } from "./scopes.js";

export const CARD_RECEIPT_VERSION = "mandate-card-receipt@1" as const;
export const CARD_RECEIPT_JWS_TYP = "mandate-card-receipt+jws" as const;

export type CardReceiptFields = Omit<CardReceiptPayload, "version" | "statement">;

export type VerifyCardReceiptResult =
  | { readonly ok: true; readonly receipt: CardReceiptPayload }
  | { readonly ok: false; readonly code: "malformed" | Extract<VerifyJwsResult, { ok: false }>["code"] };

const REASONS: Partial<Record<CardDeclineCode, string>> = {
  cap_exceeded: "it is over the mandate's spending limit",
  currency_not_allowed: "the mandate does not allow this currency",
  exhausted: "the mandate has no uses left",
  expired: "the mandate has expired",
  hold_conflict: "this authorization was already used for a different or finished purchase",
  hold_unavailable: "the spending limit could not be checked in time",
  mcc_not_allowed: "the mandate does not allow this merchant category",
  merchant_not_allowed: "the mandate does not allow this merchant",
  not_covered: "the mandate does not cover this card purchase",
  revoked: "the mandate was revoked",
  root_key_not_enrolled: "the mandate was not signed by this card's holder",
};

const isoTime = (seconds: number): string => new Date(seconds * 1000).toISOString().replace(".000Z", "Z");

/** Render the sentence a cardholder reads. It is a pure function of the signed fields. */
export function renderCardStatement(fields: CardReceiptFields): string {
  const merchant = fields.merchant_name ?? fields.merchant;
  const place = merchant === null ? "" : ` at "${merchant}"`;
  const purchase = `${formatMinorUnits(fields.amount_cents)} ${fields.currency}${place} (category ${fields.mcc}) on ${isoTime(fields.iat)}`;
  if (fields.code !== "approved") {
    return `Declined ${purchase}: ${REASONS[fields.code] ?? "the mandate could not be verified"}.`;
  }
  const limit = fields.covered_by === null ? null : parsePaymentScopeMax(fields.covered_by);
  const within = limit === null ? "" : `, within the mandate's ${formatMinorUnits(limit)} ${fields.currency} limit`;
  const held = fields.hold_expires_at === null ? "" : ` Funds are held until ${isoTime(fields.hold_expires_at)}.`;
  return `Approved ${purchase}${within}.${held}`;
}

/** Sign a decision with an ES256 key. */
export async function signCardReceipt(
  fields: CardReceiptFields,
  key: { readonly kid: string; readonly privateKey: CryptoKey },
): Promise<{ readonly jws: string; readonly statement: string }> {
  const statement = renderCardStatement(fields);
  const payload: CardReceiptPayload = { ...fields, version: CARD_RECEIPT_VERSION, statement };
  const jws = await signCompactEs256Jws({ ...payload }, key.privateKey, { typ: CARD_RECEIPT_JWS_TYP, kid: key.kid });
  return { jws, statement };
}

/**
 * Verify a receipt's signature and that its sentence matches its data, so a reader who sees
 * only the sentence is not told something the fields contradict.
 */
export async function verifyCardReceipt(
  jws: unknown,
  publicKey: P256PublicJwk | CryptoKey,
): Promise<VerifyCardReceiptResult> {
  const verified = await verifyCompactEs256Jws(jws, publicKey, { expectedTyp: CARD_RECEIPT_JWS_TYP });
  if (!verified.ok) return { ok: false, code: verified.code };
  const receipt = verified.payload as unknown as CardReceiptPayload;
  try {
    if (receipt.version !== CARD_RECEIPT_VERSION || renderCardStatement(receipt) !== receipt.statement) {
      return { ok: false, code: "malformed" };
    }
  } catch {
    return { ok: false, code: "malformed" };
  }
  return { ok: true, receipt };
}
