/** Contracts for the JIT card authorizer: request, spend-hold seam, decision, and signed receipt. */

import type { MandateRefOracle, OfflineErrorCode, P256PrivateJwk, P256PublicJwk } from "@sibylline-labs/mandate";
import type { CARD_DECLINE_CODES, PaymentCurrency, PaymentRailKind, SpendHopBudget } from "./types.js";

export type CardDeclineCode =
  | (typeof CARD_DECLINE_CODES)[number]
  | OfflineErrorCode
  | "cap_exceeded"
  | "exhausted"
  | "revoked";

/** One card authorization, normalized from a processor webhook or an ISO 8583 message. */
export interface CardAuthorizationRequest {
  /** Stable across network retransmissions; becomes the hold ID. Never a card number. */
  readonly authorizationId: string;
  readonly amountCents: number;
  readonly currency: PaymentCurrency;
  readonly mcc: string;
  /** Canonical mandate ref, e.g. `card:<acquirer>/<card acceptor id>`. */
  readonly merchant?: string;
  readonly merchantName?: string;
}

/** Decoded ISO 8583:1987 message: `fields` is keyed by data element number (`"4"`, `"18"`, ...). */
export interface Iso8583Message {
  readonly mti: string;
  readonly fields: Readonly<Record<string, string>>;
}

export interface SpendHoldHop extends SpendHopBudget {
  readonly maxUses: number;
}

export interface SpendHoldRequest {
  readonly holdId: string;
  readonly rootId: string;
  readonly chainDigest: string;
  /** Exact authorized action: amount, currency, MCC, and merchant. */
  readonly scope: string;
  readonly amountCents: number;
  readonly currency: PaymentCurrency;
  /**
   * Root first, leaf last, and every entry must have room. A hop whose scopes put several caps on
   * the purchase has one entry per cap, all with the same `hopId`: count its use once.
   */
  readonly hops: ReadonlyArray<SpendHoldHop>;
  /** UNIX epoch seconds. */
  readonly now: number;
  readonly expiresAt: number;
}

export type SpendHoldResult =
  | { readonly ok: true; readonly expiresAt: number; readonly replayed: boolean }
  | { readonly ok: false; readonly code: "revoked" | "cap_exceeded" | "exhausted" | "hold_conflict" };

/**
 * The only state the authorizer needs. `reserve` must be one atomic step, such as a single call
 * to a Durable Object named by `rootId`, that:
 *  1. refuses a revoked root;
 *  2. returns the live hold when `holdId` repeats with the same `chainDigest` and `scope`,
 *     and `hold_conflict` when it repeats with anything else;
 *  3. checks every cumulative cap and every hop's use count, then records the hold, or records nothing.
 */
export interface SpendHoldStore {
  readonly reserve: (request: SpendHoldRequest) => SpendHoldResult | Promise<SpendHoldResult>;
  /**
   * Withdraw one `reserve` that answered `ok` after its purchase had been declined. When every
   * `reserve` that returned this hold has been withdrawn, end it and give back its money and its
   * use. Leave it alone while another one stands (the network retransmitted, and that attempt was
   * approved) or once it is captured. True only for the call that ended the hold.
   *
   * Without this method a late hold keeps its money until it lapses, and its use for good.
   */
  readonly abort?: (rootId: string, holdId: string) => boolean | Promise<boolean>;
}

export interface CardVerifyOptions {
  readonly expectedRpId: string;
  readonly expectedOrigin: string;
  /** Rail the card runs on. When omitted, a mandate bound to a `rail` declines. */
  readonly rail?: PaymentRailKind;
  readonly refContains?: MandateRefOracle;
  /** UNIX epoch seconds. */
  readonly now?: () => number;
}

export interface CardAuthorizationInput {
  readonly request: CardAuthorizationRequest | Iso8583Message;
  /** `mandate-proof@1` bundle stored for this card. */
  readonly proof: unknown;
  /** Passkeys enrolled by this card's holder. A proof rooted in any other key declines. */
  readonly enrolledPasskeys: ReadonlyArray<P256PublicJwk>;
}

export interface VerifiedCardAuthorization {
  readonly ok: true;
  readonly request: CardAuthorizationRequest;
  readonly rootId: string;
  readonly chainDigest: string;
  readonly scope: string;
  readonly coveredBy: string;
  readonly hops: ReadonlyArray<SpendHoldHop>;
}

export interface CardVerificationFailure {
  readonly ok: false;
  readonly code: CardDeclineCode;
  readonly detail: string;
  /** `null` when the request itself was malformed. */
  readonly request: CardAuthorizationRequest | null;
}

export interface CardAuthorizerOptions extends CardVerifyOptions {
  readonly holds: SpendHoldStore;
  /** ES256 key that signs receipts. */
  readonly receiptKey: { readonly kid: string; readonly privateKey: CryptoKey | P256PrivateJwk };
  /** Seconds before an uncaptured hold lapses (default 7 days). */
  readonly holdTtlSeconds?: number;
  /** Decline with `hold_unavailable` when the store has not answered in this many milliseconds. */
  readonly holdTimeoutMs?: number;
  /**
   * Keeps the host alive for the work that follows a timed-out decline: waiting for the late hold
   * and withdrawing it. On Cloudflare Workers pass `(work) => ctx.waitUntil(work)`.
   */
  readonly waitUntil?: (work: Promise<void>) => void;
}

export interface CardReceiptPayload {
  readonly version: "mandate-card-receipt@1";
  readonly authorization_id: string;
  readonly code: "approved" | CardDeclineCode;
  /** ISO 8583 DE39. */
  readonly response_code: string;
  readonly amount_cents: number;
  readonly currency: PaymentCurrency;
  readonly mcc: string;
  readonly merchant: string | null;
  readonly merchant_name: string | null;
  readonly root_id: string | null;
  readonly chain_digest: string | null;
  /** Signed mandate scope with the smallest limit that applied to the purchase. */
  readonly covered_by: string | null;
  readonly hold_expires_at: number | null;
  readonly iat: number;
  /** Plain-English rendering of the fields above. */
  readonly statement: string;
}

export interface CardAuthorizationDecision {
  readonly approved: boolean;
  readonly code: "approved" | CardDeclineCode;
  /** ISO 8583 DE39 to return to the network. */
  readonly responseCode: string;
  readonly detail: string;
  readonly hold: { readonly id: string; readonly expiresAt: number; readonly replayed: boolean } | null;
  /** Compact JWS (`mandate-card-receipt+jws`), or `null` when the request was malformed. */
  readonly receipt: string | null;
  readonly statement: string | null;
}

export interface CardAuthorizer {
  readonly authorize: (input: CardAuthorizationInput) => Promise<CardAuthorizationDecision>;
}
