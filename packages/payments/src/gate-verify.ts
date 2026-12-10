/**
 * Tier 1 (offline + HTTP PoP) and Tier 2 (online Authority + JWKS stamp)
 * cryptographic verification and per-hop spend ceiling extraction for `PaymentGate`.
 */

import {
  coveringScope,
  mandateStampOf,
  verifyHttpRequest,
  verifyMandateStamp,
  verifyOfflineProof,
  type MandateJwks,
  type MandateNarrowsCtx,
  type MandateRegistry,
  type MandateUseGranted,
  type ReplayStore,
} from "@sibylline-labs/mandate";
import { redactPaymentText } from "./redact.js";
import { parsePaymentScopeMax } from "./scopes.js";
import type {
  PaymentAuthorityLike,
  PaymentAuthorizeInput,
  PaymentDenial,
  PaymentDenialCode,
  PaymentGateOptions,
  PaymentMandateGrant,
  PaymentStateStore,
  SpendHopBudget,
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
  readonly offlineUseCheck: { readonly chainDigest: string; readonly maxUses: number } | null;
}

export interface VerifyCredentialContext {
  readonly options: PaymentGateOptions;
  readonly registry: MandateRegistry;
  readonly narrowsCtx: MandateNarrowsCtx;
  readonly replayStore: ReplayStore;
  readonly stateStore: PaymentStateStore;
  readonly onlineRootScopes: ReadonlyMap<string, ReadonlySet<string>>;
  readonly getAuthority: () => PaymentAuthorityLike | null;
  readonly getJwks: () => MandateJwks | null;
  readonly setJwks: (jwks: MandateJwks) => void;
  readonly now: number;
}

function extractOfflineHopBudgets(
  rootDigest: string,
  rootScopes: ReadonlyArray<string>,
  links: ReadonlyArray<{ readonly parent_digest: string; readonly scopes: ReadonlyArray<string> }>,
  chainDigest: string,
  requiredScope: string,
  narrowsCtx: MandateNarrowsCtx,
  registry: MandateRegistry,
): ReadonlyArray<SpendHopBudget> | null {
  const hops: Array<SpendHopBudget> = [];
  const pushHop = (hopId: string, scopes: ReadonlyArray<string>): boolean => {
    const covered = coveringScope(scopes, requiredScope, narrowsCtx);
    if (covered === null) return false;
    const capCents = parsePaymentScopeMax(covered, registry);
    if (capCents === null) return false;
    hops.push({ hopId, scopeKey: covered, capCents });
    return true;
  };
  if (!pushHop(rootDigest, rootScopes)) return null;
  for (let i = 0; i < links.length; i += 1) {
    const hopId = i === links.length - 1 ? chainDigest : links[i + 1]!.parent_digest;
    if (!pushHop(hopId, links[i]!.scopes)) return null;
  }
  return hops;
}

function extractOnlineHopBudgets(
  rootId: string,
  mandateId: string,
  leafCoveredScope: string,
  requiredScope: string,
  ctx: VerifyCredentialContext,
): ReadonlyArray<SpendHopBudget> | null {
  const hops: Array<SpendHopBudget> = [];
  const registered = ctx.onlineRootScopes.get(rootId);
  if (registered !== undefined && registered.size > 0) {
    const rootCovered = coveringScope([...registered], requiredScope, ctx.narrowsCtx);
    if (rootCovered === null) return null;
    const cap = ctx.stateStore.getRootCap(rootId, rootCovered) ?? parsePaymentScopeMax(rootCovered, ctx.registry);
    if (cap === null) return null;
    hops.push({ hopId: rootId, scopeKey: rootCovered, capCents: cap });
  }
  const leafCap = parsePaymentScopeMax(leafCoveredScope, ctx.registry);
  if (leafCap === null) return null;
  hops.push({ hopId: mandateId, scopeKey: leafCoveredScope, capCents: leafCap });
  return hops;
}

async function checkOnlineStamp(
  authority: PaymentAuthorityLike,
  granted: MandateUseGranted,
  secrets: ReadonlyArray<string>,
  ctx: VerifyCredentialContext,
): Promise<PaymentDenial | null> {
  const cfg = ctx.options.online?.verifyStamp;
  if (!cfg?.enabled) return null;
  const stamp = mandateStampOf(granted);
  const checkOpts = {
    ...(cfg.expectedOrgId !== undefined ? { expectedOrgId: cfg.expectedOrgId } : {}),
    ...(cfg.expectedIssuer !== undefined ? { expectedIssuer: cfg.expectedIssuer } : {}),
  };
  let jwks = ctx.getJwks();
  if (jwks === null && authority.jwks !== undefined) {
    jwks = await authority.jwks();
    ctx.setJwks(jwks);
  }
  let res = await verifyMandateStamp(stamp, jwks, checkOpts);
  if (!res.verified && res.reason === "unknown_key" && authority.jwks !== undefined && cfg.jwks === undefined) {
    jwks = await authority.jwks();
    ctx.setJwks(jwks);
    res = await verifyMandateStamp(stamp, jwks, checkOpts);
  }
  return res.verified ? null : makePaymentDenial(res.reason, `Mandate stamp rejected: ${res.reason}`, secrets, true);
}

function buildOfflineVerifiedResult(
  tier: "offline" | "http_pop",
  input: PaymentAuthorizeInput,
  requiredScope: string,
  verified: {
    readonly rootDigest: string;
    readonly chainDigest: string;
    readonly depth: number;
    readonly coveredBy: string | null;
    readonly root: { readonly scopes: ReadonlyArray<string> };
    readonly links: ReadonlyArray<{ readonly parent_digest: string; readonly scopes: ReadonlyArray<string> }>;
    readonly leaf: { readonly max_uses: number };
  },
  ctx: VerifyCredentialContext,
  secrets: ReadonlyArray<string>,
  popJti?: string,
): VerifiedPaymentCrypto | PaymentDenial {
  const hopBudgets = extractOfflineHopBudgets(
    verified.rootDigest,
    verified.root.scopes,
    verified.links,
    verified.chainDigest,
    requiredScope,
    ctx.narrowsCtx,
    ctx.registry,
  );
  if (hopBudgets === null) {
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
    hopBudgets,
    offlineUseCheck: { chainDigest: verified.chainDigest, maxUses: verified.leaf.max_uses },
  };
}

/** Verify a payment credential (offline, HTTP PoP, or online Authority) before state mutation. */
export async function verifyPaymentCredential(
  input: PaymentAuthorizeInput,
  requiredScope: string,
  secrets: ReadonlyArray<string>,
  ctx: VerifyCredentialContext,
): Promise<VerifiedPaymentCrypto | PaymentDenial> {
  const { options, registry, narrowsCtx, replayStore, now } = ctx;
  const refContains = narrowsCtx.refContains;

  if (input.credential.kind === "offline") {
    if (options.requirePop === true) {
      return makePaymentDenial("missing_pop", "HTTP Proof-of-Possession (X-Mandate-Pop) is required by gate policy", secrets, true);
    }
    const verified = await verifyOfflineProof(input.credential.proof, {
      ...options.offline,
      registry,
      ...(refContains !== undefined ? { refContains } : {}),
      now,
      requiredScope,
    });
    if (!verified.ok) return makePaymentDenial(verified.code, verified.detail, secrets);
    return buildOfflineVerifiedResult("offline", input, requiredScope, verified, ctx, secrets);
  }

  if (input.credential.kind === "http_pop") {
    const verified = await verifyHttpRequest(input.credential.request, {
      ...(options.offline?.expectedRpId !== undefined ? { expectedRpId: options.offline.expectedRpId } : {}),
      ...(options.offline?.expectedOrigin !== undefined ? { expectedWebAuthnOrigin: options.offline.expectedOrigin } : {}),
      ...(options.expectedRequestOrigin !== undefined ? { expectedRequestOrigin: options.expectedRequestOrigin } : {}),
      ...(options.maxPopAgeSeconds !== undefined ? { maxPopAgeSeconds: options.maxPopAgeSeconds } : {}),
      ...(options.maxClockSkewSeconds !== undefined ? { maxClockSkewSeconds: options.maxClockSkewSeconds } : {}),
      ...(input.credential.proof !== undefined ? { proof: input.credential.proof } : {}),
      ...(input.credential.pop !== undefined ? { pop: input.credential.pop } : {}),
      ...(input.credential.body !== undefined ? { body: input.credential.body } : {}),
      registry,
      ...(refContains !== undefined ? { refContains } : {}),
      replayStore,
      now,
      scopeMapper: () => requiredScope,
    });
    if (!verified.ok) return makePaymentDenial(verified.code, verified.detail, secrets);
    return buildOfflineVerifiedResult("http_pop", input, requiredScope, verified, ctx, secrets, verified.pop.jti);
  }

  // Tier 2: Online Authority spend
  const authority = ctx.getAuthority();
  if (authority === null) {
    return makePaymentDenial("authority_error", "Online Mandate Authority is not configured", secrets, true);
  }
  let spendResult: Awaited<ReturnType<PaymentAuthorityLike["use"]>>;
  try {
    spendResult = await authority.use({
      handle: input.credential.handle,
      session: input.credential.session,
      scope: requiredScope,
    });
  } catch (err) {
    const name = err instanceof Error ? err.name : "AuthorityError";
    return makePaymentDenial("authority_error", `Online authority request failed (${name})`, secrets, true);
  }
  if (spendResult._tag !== "granted") {
    return makePaymentDenial(spendResult.code, `Authority refused payment spend: ${spendResult.code}`, secrets);
  }
  const stampErr = await checkOnlineStamp(authority, spendResult, secrets, ctx);
  if (stampErr !== null) return stampErr;

  const hopBudgets = extractOnlineHopBudgets(spendResult.root_id, spendResult.id, spendResult.scope, requiredScope, ctx);
  if (hopBudgets === null) {
    return makePaymentDenial("not_covered", "Granted online scope does not cover payment spend ceiling", secrets, false);
  }
  return {
    ok: true,
    grant: {
      tier: "online",
      rail: input.rail,
      rootId: spendResult.root_id,
      chainDigest: spendResult.chain_digest,
      scope: requiredScope,
      coveredBy: spendResult.scope,
      amountCents: input.amountCents,
      currency: input.currency,
      ...(input.merchant !== undefined ? { merchant: input.merchant } : {}),
      depth: 0,
      mandateId: spendResult.id,
      useId: spendResult.use_id,
      stamp: mandateStampOf(spendResult),
    },
    hopBudgets,
    offlineUseCheck: null,
  };
}
