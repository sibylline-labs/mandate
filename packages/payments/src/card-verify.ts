/** Stateless half of a JIT card authorization: passkey mandate chain against one purchase. */

import {
  canonicalJson,
  decodeRegisteredScope,
  normalizeP256PublicJwk,
  refContains,
  sha256Base64Url,
  spendCapsOf,
  verifyOfflineProof,
  type MandateNarrowsCtx,
  type P256PublicJwk,
} from "@sibylline-labs/mandate";
import { parseCardRequest } from "./card-request.js";
import type {
  CardAuthorizationInput,
  CardAuthorizationRequest,
  CardDeclineCode,
  CardVerificationFailure,
  CardVerifyOptions,
  SpendHoldHop,
  VerifiedCardAuthorization,
} from "./card-types.js";
import { buildPaymentScope, PAYMENT_MANDATE_REGISTRY, PAYMENT_SCOPE_VERB } from "./scopes.js";

const DECLINE_DETAIL = {
  currency_not_allowed: "Mandate does not allow this currency",
  merchant_not_allowed: "Mandate does not allow this merchant",
  mcc_not_allowed: "Mandate does not allow this merchant category",
  cap_exceeded: "Purchase is over the mandate's spending limit",
  not_covered: "Mandate does not cover this card purchase",
} as const;

type CoverageCode = keyof typeof DECLINE_DETAIL;

function isEnrolled(rootKey: P256PublicJwk, enrolled: ReadonlyArray<P256PublicJwk>): boolean {
  return enrolled.some((raw) => {
    const key = normalizeP256PublicJwk(raw);
    return key !== null && key.x === rootKey.x && key.y === rootKey.y;
  });
}

/** Name why no leaf scope covers the purchase, using the scope that came closest. */
function explainUncovered(
  scopes: ReadonlyArray<string>,
  request: CardAuthorizationRequest,
  options: CardVerifyOptions,
): CoverageCode {
  let closest: ReadonlyArray<CoverageCode> | null = null;
  for (const scope of scopes) {
    const decoded = decodeRegisteredScope(scope, PAYMENT_MANDATE_REGISTRY);
    if (decoded === null || decoded.verb !== PAYMENT_SCOPE_VERB) continue;
    const allows = (key: string, value: string | undefined): boolean => {
      const bound = decoded.params.get(key);
      return bound === undefined || (value !== undefined && bound.split(",").includes(value));
    };
    const merchant = decoded.params.get("merchant");
    const misses: Array<CoverageCode> = [];
    if (!allows("rail", options.rail)) misses.push("not_covered");
    if (!allows("currency", request.currency)) misses.push("currency_not_allowed");
    if (merchant !== undefined && !refContains(merchant, request.merchant, options.refContains)) {
      misses.push("merchant_not_allowed");
    }
    if (!allows("mcc", request.mcc)) misses.push("mcc_not_allowed");
    if (request.amountCents > Number(decoded.params.get("max"))) misses.push("cap_exceeded");
    if (closest === null || misses.length < closest.length) closest = misses;
  }
  return closest?.[0] ?? "not_covered";
}

/**
 * Verify a card authorization with zero I/O. Success means the mandate allows this purchase on
 * its own terms; revocation and cumulative spend are decided by `SpendHoldStore.reserve`.
 */
export async function verifyCardAuthorization(
  input: CardAuthorizationInput,
  options: CardVerifyOptions,
): Promise<VerifiedCardAuthorization | CardVerificationFailure> {
  const parsed = parseCardRequest(input.request);
  if (!parsed.ok) return { ...parsed, request: null };
  const { request } = parsed;
  const fail = (code: CardDeclineCode, detail: string): CardVerificationFailure => ({ ok: false, code, detail, request });

  const ctx: MandateNarrowsCtx = {
    registry: PAYMENT_MANDATE_REGISTRY,
    ...(options.refContains !== undefined ? { refContains: options.refContains } : {}),
  };
  const verified = await verifyOfflineProof(input.proof, {
    ...ctx,
    expectedRpId: options.expectedRpId,
    expectedOrigin: options.expectedOrigin,
    ...(options.now !== undefined ? { now: options.now() } : {}),
  });
  if (!verified.ok) return fail(verified.code, verified.detail);

  // The proof carries its own root key, so a valid signature alone proves nothing about the holder.
  const rootKey = normalizeP256PublicJwk((input.proof as { root: { public_key_jwk: unknown } }).root.public_key_jwk);
  if (rootKey === null || !isEnrolled(rootKey, input.enrolledPasskeys)) {
    return fail("root_key_not_enrolled", "Mandate was not signed by a passkey enrolled for this card");
  }

  const scope = buildPaymentScope({
    maxCents: request.amountCents,
    currency: request.currency,
    mcc: request.mcc,
    ...(request.merchant !== undefined ? { merchant: request.merchant } : {}),
    ...(options.rail !== undefined ? { rail: options.rail } : {}),
  });
  const leafCaps = spendCapsOf(verified.leaf.scopes, scope, ctx);
  if (leafCaps === null) {
    const code = explainUncovered(verified.leaf.scopes, request, options);
    return fail(code, DECLINE_DETAIL[code]);
  }

  // Each hop is keyed by its own digest whether it is the leaf or a parent. Spend an agent makes
  // directly and spend its sub-agents make therefore count against the same cap.
  const hops: Array<SpendHoldHop> = [];
  for (const [index, terms] of [verified.root, ...verified.links].entries()) {
    const caps = spendCapsOf(terms.scopes, scope, ctx);
    if (caps === null) return fail("not_covered", DECLINE_DETAIL.not_covered);
    // One scope covers the purchase, but another that also describes it is too small for it.
    if (caps.some((cap) => request.amountCents > cap.max)) return fail("cap_exceeded", DECLINE_DETAIL.cap_exceeded);
    const hopId =
      index === 0
        ? verified.rootDigest
        : (verified.links[index]?.parent_digest ?? (await sha256Base64Url(canonicalJson(terms))));
    for (const cap of caps) hops.push({ hopId, scopeKey: cap.scope, capCents: cap.max, maxUses: terms.max_uses });
  }
  const tightest = leafCaps.reduce((a, b) => (b.max < a.max ? b : a));

  return {
    ok: true,
    request,
    rootId: verified.rootDigest,
    chainDigest: verified.chainDigest,
    scope,
    coveredBy: tightest.scope,
    hops,
  };
}
