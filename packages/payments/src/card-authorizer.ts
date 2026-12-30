/** JIT card authorizer: verify the mandate, reserve the hold in one store call, sign the receipt. */

import { importP256SignKey } from "@sibylline-labs/mandate";
import { signCardReceipt } from "./card-receipt.js";
import { cardResponseCode } from "./card-request.js";
import type {
  CardAuthorizationDecision,
  CardAuthorizationInput,
  CardAuthorizer,
  CardAuthorizerOptions,
  CardDeclineCode,
  SpendHoldRequest,
  SpendHoldResult,
} from "./card-types.js";
import { verifyCardAuthorization } from "./card-verify.js";

const DEFAULT_HOLD_TTL_SECONDS = 7 * 24 * 60 * 60;

const HOLD_DETAIL = {
  revoked: "Mandate root has been revoked",
  cap_exceeded: "Purchase would exceed the mandate's cumulative spending limit",
  exhausted: "Mandate has no uses left",
  hold_conflict: "Authorization ID was already used for a different or finished purchase",
  hold_unavailable: "Spend hold store did not answer",
} as const;

type HoldOutcome = SpendHoldResult | { readonly ok: false; readonly code: "hold_unavailable" };

const UNAVAILABLE = { ok: false, code: "hold_unavailable" } as const;
const TIMED_OUT = { ok: false, code: "hold_unavailable" } as const;

/**
 * One attempt, never retried: the network has its own deadline and retransmits with the same ID.
 * The network does not reverse a decline, so a hold that lands after the deadline is withdrawn.
 */
async function reserveOnce(
  { holds, holdTimeoutMs: timeoutMs, waitUntil }: CardAuthorizerOptions,
  request: SpendHoldRequest,
): Promise<HoldOutcome> {
  const attempt = (async (): Promise<HoldOutcome> => holds.reserve(request))().catch(() => UNAVAILABLE);
  if (timeoutMs === undefined) return attempt;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<HoldOutcome>((resolve) => {
    timer = setTimeout(() => resolve(TIMED_OUT), timeoutMs);
  });
  const outcome = await Promise.race([attempt, deadline]);
  clearTimeout(timer);
  if (outcome === TIMED_OUT) {
    const withdrawn = attempt
      .then(async (late) => {
        if (late.ok) await holds.abort?.(request.rootId, request.holdId);
      })
      // Nobody is left to tell. The hold still lapses at `expiresAt`.
      .catch(() => undefined);
    waitUntil?.(withdrawn);
  }
  return outcome;
}

/** Create an authorizer. Performs no I/O and imports no keys until the first authorization. */
export function createCardAuthorizer(options: CardAuthorizerOptions): CardAuthorizer {
  const holdTtlSeconds = options.holdTtlSeconds ?? DEFAULT_HOLD_TTL_SECONDS;
  if (!Number.isSafeInteger(holdTtlSeconds) || holdTtlSeconds < 1) {
    throw new TypeError("createCardAuthorizer: holdTtlSeconds must be a positive integer");
  }
  const clock = options.now ?? (() => Math.floor(Date.now() / 1000));
  const { kid, privateKey } = options.receiptKey;
  let signingKey: Promise<CryptoKey | null> | null = null;

  return {
    authorize: async (input: CardAuthorizationInput): Promise<CardAuthorizationDecision> => {
      // Resolved before any hold is taken, so a bad key cannot strand a customer's funds.
      signingKey ??= privateKey instanceof CryptoKey ? Promise.resolve(privateKey) : importP256SignKey(privateKey);
      const key = await signingKey;
      if (key === null) throw new TypeError("createCardAuthorizer: receiptKey.privateKey is not a P-256 private key");

      const now = clock();
      const verified = await verifyCardAuthorization(input, { ...options, now: () => now });
      const { request } = verified;
      let code: "approved" | CardDeclineCode;
      let detail: string;
      let hold: CardAuthorizationDecision["hold"] = null;

      if (verified.ok) {
        const outcome = await reserveOnce(options, {
          holdId: verified.request.authorizationId,
          rootId: verified.rootId,
          chainDigest: verified.chainDigest,
          scope: verified.scope,
          amountCents: verified.request.amountCents,
          currency: verified.request.currency,
          hops: verified.hops,
          now,
          expiresAt: now + holdTtlSeconds,
        });
        if (outcome.ok) {
          code = "approved";
          detail = "Purchase approved and held";
          hold = { id: verified.request.authorizationId, expiresAt: outcome.expiresAt, replayed: outcome.replayed };
        } else {
          code = outcome.code;
          detail = HOLD_DETAIL[outcome.code];
        }
      } else {
        ({ code, detail } = verified);
      }

      const responseCode = cardResponseCode(code);
      const base = { approved: code === "approved", code, responseCode, detail, hold };
      if (request === null) return { ...base, receipt: null, statement: null };

      const { jws, statement } = await signCardReceipt(
        {
          authorization_id: request.authorizationId,
          code,
          response_code: responseCode,
          amount_cents: request.amountCents,
          currency: request.currency,
          mcc: request.mcc,
          merchant: request.merchant ?? null,
          merchant_name: request.merchantName ?? null,
          root_id: verified.ok ? verified.rootId : null,
          chain_digest: verified.ok ? verified.chainDigest : null,
          covered_by: verified.ok ? verified.coveredBy : null,
          hold_expires_at: hold?.expiresAt ?? null,
          iat: now,
        },
        { kid, privateKey: key },
      );
      return { ...base, receipt: jws, statement };
    },
  };
}
