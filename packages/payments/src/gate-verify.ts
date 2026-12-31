/**
 * Tier 1 (offline + HTTP PoP) cryptographic verification for `PaymentGate`, and the denial and
 * context shapes it shares with Tier 2 (`gate-online.ts`).
 */

import {
  verifyHttpRequest,
  verifyOfflineProof,
  type MandateJwks,
  type MandateNarrowsCtx,
  type MandateRegistry,
  type ReplayStore,
} from "@sibylline-labs/mandate";
import { extractOfflineHops, type OfflineHopTerms } from "./gate-hops.js";
import { redactPaymentText } from "./redact.js";
import type {
  IdempotencyStore,
  PaymentAuthorityLike,
  PaymentAuthorizeInput,
  PaymentCredentialInput,
  PaymentDenial,
  PaymentDenialCode,
  PaymentGateOptions,
  PaymentMandateGrant,
  PaymentStateStore,
  SpendHopBudget,
  SpendHopUse,
} from "./types.js";

const NON_TAMPER_CODES = new Set<PaymentDenialCode>([
  "not_covered",
  "cap_exceeded",
  "exhausted",
  "expired",
  "revoked",
  "idempotency_conflict",
  "credential_already_issued",
  "rail_error",
  "rail_misconfigured",
  "intent_not_found",
  "card_not_found",
  "line_unverified",
]);

export function makePaymentDenial(
  code: PaymentDenialCode,
  rawDetail: string,
  secrets: ReadonlyArray<string> = [],
  tamperOverride?: boolean,
): PaymentDenial {
  return {
    ok: false,
    code,
    detail: redactPaymentText(rawDetail, secrets),
    tamper: tamperOverride ?? !NON_TAMPER_CODES.has(code),
  };
}

export interface VerifiedPaymentCrypto {
  readonly ok: true;
  readonly grant: PaymentMandateGrant;
  readonly hopBudgets: ReadonlyArray<SpendHopBudget>;
  /** One entry per hop of an offline chain; empty for online grants, whose Authority counts uses. */
  readonly offlineUseChecks: ReadonlyArray<SpendHopUse>;
}

export interface VerifyCredentialContext {
  readonly options: PaymentGateOptions;
  readonly registry: MandateRegistry;
  readonly narrowsCtx: MandateNarrowsCtx;
  readonly replayStore: ReplayStore;
  readonly stateStore: PaymentStateStore;
  readonly idempotencyStore: IdempotencyStore;
  readonly scopedIdempotencyKey: string | null;
  readonly onlineRootScopes: ReadonlyMap<string, ReadonlySet<string>>;
  readonly getAuthority: () => PaymentAuthorityLike | null;
  readonly getJwks: () => MandateJwks | null;
  readonly setJwks: (jwks: MandateJwks) => void;
  readonly now: number;
}

async function buildOfflineVerifiedResult(
  tier: "offline" | "http_pop",
  input: PaymentAuthorizeInput,
  requiredScope: string,
  verified: {
    readonly rootDigest: string;
    readonly chainDigest: string;
    readonly depth: number;
    readonly coveredBy: string | null;
    readonly root: OfflineHopTerms;
    readonly links: ReadonlyArray<OfflineHopTerms & { readonly parent_digest: string }>;
  },
  ctx: VerifyCredentialContext,
  secrets: ReadonlyArray<string>,
  popJti?: string,
): Promise<VerifiedPaymentCrypto | PaymentDenial> {
  const hops = await extractOfflineHops(
    verified.rootDigest,
    verified.root,
    verified.links,
    requiredScope,
    ctx.narrowsCtx,
  );
  if (hops === null) {
    return makePaymentDenial("not_covered", "Chain scopes do not cover required payment scope", secrets, false);
  }
  return {
    ok: true,
    grant: {
      tier,
      rail: input.rail,
      rootId: verified.rootDigest,
      chainDigest: verified.chainDigest,
      scope: requiredScope,
      coveredBy: verified.coveredBy ?? requiredScope,
      amountCents: input.amountCents,
      currency: input.currency,
      ...(input.merchant !== undefined ? { merchant: input.merchant } : {}),
      depth: verified.depth,
      ...(popJti !== undefined ? { popJti } : {}),
    },
    hopBudgets: hops.budgets,
    offlineUseChecks: hops.uses,
  };
}

export type OfflinePaymentCredential = Exclude<PaymentCredentialInput, { readonly kind: "online" }>;

/** Verify an offline or HTTP PoP payment credential before state mutation. */
export async function verifyPaymentCredential(
  input: PaymentAuthorizeInput,
  credential: OfflinePaymentCredential,
  requiredScope: string,
  secrets: ReadonlyArray<string>,
  ctx: VerifyCredentialContext,
): Promise<VerifiedPaymentCrypto | PaymentDenial> {
  const { options, registry, narrowsCtx, replayStore, now } = ctx;
  const refContains = narrowsCtx.refContains;

  if (credential.kind === "offline") {
    if (options.requirePop === true) {
      return makePaymentDenial("missing_pop", "HTTP Proof-of-Possession (X-Mandate-Pop) is required by gate policy", secrets, true);
    }
    const verified = await verifyOfflineProof(credential.proof, {
      ...options.offline,
      registry,
      ...(refContains !== undefined ? { refContains } : {}),
      now,
      requiredScope,
    });
    if (!verified.ok) return makePaymentDenial(verified.code, verified.detail, secrets);
    return await buildOfflineVerifiedResult("offline", input, requiredScope, verified, ctx, secrets);
  }

  const verified = await verifyHttpRequest(credential.request, {
    ...(options.offline?.expectedRpId !== undefined ? { expectedRpId: options.offline.expectedRpId } : {}),
    ...(options.offline?.expectedOrigin !== undefined ? { expectedWebAuthnOrigin: options.offline.expectedOrigin } : {}),
    ...(options.offline?.enrolledRootKeys !== undefined ? { enrolledRootKeys: options.offline.enrolledRootKeys } : {}),
    ...(options.offline?.allowUnenrolledRoot !== undefined ? { allowUnenrolledRoot: options.offline.allowUnenrolledRoot } : {}),
    ...(options.expectedRequestOrigin !== undefined ? { expectedRequestOrigin: options.expectedRequestOrigin } : {}),
    ...(options.maxPopAgeSeconds !== undefined ? { maxPopAgeSeconds: options.maxPopAgeSeconds } : {}),
    ...(options.maxClockSkewSeconds !== undefined ? { maxClockSkewSeconds: options.maxClockSkewSeconds } : {}),
    ...(credential.proof !== undefined ? { proof: credential.proof } : {}),
    ...(credential.pop !== undefined ? { pop: credential.pop } : {}),
    ...(credential.body !== undefined ? { body: credential.body } : {}),
    registry,
    ...(refContains !== undefined ? { refContains } : {}),
    replayStore,
    now,
    scopeMapper: () => requiredScope,
  });
  if (!verified.ok) return makePaymentDenial(verified.code, verified.detail, secrets);
  return await buildOfflineVerifiedResult("http_pop", input, requiredScope, verified, ctx, secrets, verified.pop.jti);
}
