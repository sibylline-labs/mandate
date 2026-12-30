/**
 * Tier 2 (online Authority) verification for `PaymentGate`.
 *
 * An Authority `use` cannot be taken back, so everything this process can refuse on its own is
 * refused first. A payment passes only when every hop above it is known and charged: a grant names
 * its root and leaf but not the hops between them, so the caller supplies the line and the grant's
 * `chain_digest` proves it.
 */

import {
  coveringScope,
  isMandateId,
  isMandateScopeList,
  MANDATE_MAX_DEPTH,
  mandateChainDigest,
  mandateNodeDigest,
  mandateStampOf,
  spendCapOf,
  verifyMandateStamp,
  type MandateNodeClaims,
  type MandateUseGranted,
} from "@sibylline-labs/mandate";
import { hopBudgetsOf } from "./gate-hops.js";
import { makePaymentDenial, type VerifiedPaymentCrypto, type VerifyCredentialContext } from "./gate-verify.js";
import type {
  PaymentAuthorityLike,
  PaymentAuthorizeInput,
  PaymentCredentialInput,
  PaymentDenial,
  SpendHopBudget,
} from "./types.js";

type OnlineCredential = Extract<PaymentCredentialInput, { readonly kind: "online" }>;

interface OnlineLine {
  readonly rootId: string;
  readonly mandateId: string;
  readonly depth: number;
  /** What the grant must repeat, or `null` when the Authority itself described the line. */
  readonly chainDigest: string | null;
  readonly budgets: ReadonlyArray<SpendHopBudget>;
}

interface OnlineCall {
  readonly requiredScope: string;
  readonly secrets: ReadonlyArray<string>;
  readonly ctx: VerifyCredentialContext;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

const notCovered = ({ secrets }: OnlineCall): PaymentDenial =>
  makePaymentDenial("not_covered", "A hop of the online mandate does not cover the payment", secrets);
const unverified = ({ secrets }: OnlineCall): PaymentDenial =>
  makePaymentDenial("line_unverified", "The gate cannot check every hop above this mandate; pass credential.line", secrets);
const brokenLine = ({ secrets }: OnlineCall): PaymentDenial =>
  makePaymentDenial("chain_link_broken", "credential.line is not the line of the presented mandate", secrets, true);

/** The caps registered for a root: `undefined` when none are, `null` when none covers the payment. */
function registeredBudgets(rootId: string, { requiredScope, ctx }: OnlineCall): ReadonlyArray<SpendHopBudget> | null | undefined {
  const scopes = ctx.onlineRootScopes.get(rootId);
  if (scopes === undefined) return undefined;
  if (coveringScope([...scopes], requiredScope, ctx.narrowsCtx) === null) return null;
  // Each one stands on its own: an operator's lower cap must not be merged into a wider scope.
  return [...scopes].flatMap((scopeKey) => {
    const cap = spendCapOf(scopeKey, requiredScope, ctx.narrowsCtx);
    return cap === null ? [] : [{ hopId: rootId, scopeKey, capCents: ctx.stateStore.getRootCap(rootId, scopeKey) ?? cap.max }];
  });
}

/** Every cap on every known hop, or `null` when some hop does not cover the payment. */
function budgetsOf(
  rootId: string,
  hops: ReadonlyArray<{ readonly id: string; readonly scopes: ReadonlyArray<string> }>,
  call: OnlineCall,
): ReadonlyArray<SpendHopBudget> | null {
  const byBucket = new Map<string, SpendHopBudget>();
  const signed = hops.map((hop) => hopBudgetsOf(hop.id, hop.scopes, call.requiredScope, call.ctx.narrowsCtx));
  for (const budgets of [registeredBudgets(rootId, call) ?? (call.ctx.onlineRootScopes.has(rootId) ? null : []), ...signed]) {
    if (budgets === null) return null;
    for (const budget of budgets) {
      const key = JSON.stringify([budget.hopId, budget.scopeKey]);
      const prior = byBucket.get(key);
      if (prior === undefined || budget.capCents < prior.capCents) byBucket.set(key, budget);
    }
  }
  return [...byBucket.values()];
}

/** Check that `raw` is one unbroken line, root first. The grant later proves it is the right one. */
async function parseLine(raw: unknown, call: OnlineCall): Promise<OnlineLine | PaymentDenial> {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MANDATE_MAX_DEPTH + 1) return brokenLine(call);
  const digests: Array<string> = [];
  const hops: Array<MandateNodeClaims> = [];
  for (const node of raw as ReadonlyArray<unknown>) {
    if (!isRecord(node) || !isMandateId(node.id) || !isMandateScopeList(node.scopes)) return brokenLine(call);
    const above = hops[hops.length - 1];
    const linked =
      above === undefined
        ? node.parent === null
        : isRecord(node.parent) && node.parent.id === above.id && node.parent.digest === digests[digests.length - 1];
    if (!linked || node.root_id !== (hops[0]?.id ?? node.id)) return brokenLine(call);
    const claims = node as unknown as MandateNodeClaims;
    try {
      digests.push(await mandateNodeDigest(claims));
    } catch {
      return brokenLine(call);
    }
    hops.push(claims);
  }
  const rootId = hops[0]!.id;
  const budgets = budgetsOf(rootId, hops, call);
  if (budgets === null) return notCovered(call);
  return { rootId, mandateId: hops[hops.length - 1]!.id, depth: hops.length - 1, chainDigest: await mandateChainDigest(digests), budgets };
}

/** Learn a root, or a direct child of a registered root, from the Authority's read-only leaf view. */
async function readLine(
  authority: PaymentAuthorityLike,
  credential: OnlineCredential,
  call: OnlineCall,
): Promise<OnlineLine | PaymentDenial> {
  if (authority.readLeaf === undefined) return unverified(call);
  let node: unknown;
  try {
    node = await authority.readLeaf(credential.handle, credential.session);
  } catch (err) {
    // The Authority has no such route. Read by shape: an app can load two copies of the core package.
    if (isRecord(err) && (err.status === 404 || err.status === 405 || err.status === 501)) return unverified(call);
    const name = err instanceof Error ? err.name : "AuthorityError";
    return makePaymentDenial("authority_error", `Online authority read failed (${name})`, call.secrets, true);
  }
  const claims = isRecord(node) ? node.claims : null;
  if (!isRecord(claims) || !isMandateId(claims.id) || !isMandateId(claims.root_id) || !isMandateScopeList(claims.scopes)) {
    return makePaymentDenial("authority_error", "Online authority returned a malformed mandate", call.secrets, true);
  }
  const { id, root_id: rootId, scopes, parent } = claims;
  if ((node as Record<string, unknown>).revoked === true) {
    return makePaymentDenial("revoked", "Mandate has been revoked", call.secrets, false);
  }
  const depth = id === rootId ? 0 : 1;
  const childOfKnownRoot = isRecord(parent) && parent.id === rootId && call.ctx.onlineRootScopes.has(rootId);
  if (depth === 1 && !childOfKnownRoot) return unverified(call);
  const budgets = budgetsOf(rootId, [{ id, scopes }], call);
  return budgets === null ? notCovered(call) : { rootId, mandateId: id, depth, chainDigest: null, budgets };
}

/** Refuse what is already known to fail. The gate decides again, atomically, after the grant. */
function precheck(input: PaymentAuthorizeInput, line: OnlineLine, { secrets, ctx }: OnlineCall): PaymentDenial | null {
  const { stateStore, idempotencyStore, scopedIdempotencyKey } = ctx;
  if (stateStore.isRevoked(line.rootId)) {
    return makePaymentDenial("revoked", "Mandate root has been revoked", secrets, false);
  }
  if (scopedIdempotencyKey !== null && idempotencyStore.get(scopedIdempotencyKey) !== undefined) {
    return makePaymentDenial("idempotency_conflict", "Idempotency key already recorded", secrets, false);
  }
  const full =
    input.reserveSpend &&
    line.budgets.some((b) => input.amountCents > b.capCents - stateStore.getHopSpent(b.hopId, b.scopeKey));
  return full ? makePaymentDenial("cap_exceeded", "Payment exceeds a cumulative cap on its mandate line", secrets, false) : null;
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

/** Verify an online payment credential, spending one Authority use only after every local check. */
export async function verifyOnlineCredential(
  input: PaymentAuthorizeInput,
  credential: OnlineCredential,
  requiredScope: string,
  secrets: ReadonlyArray<string>,
  ctx: VerifyCredentialContext,
): Promise<VerifiedPaymentCrypto | PaymentDenial> {
  const call: OnlineCall = { requiredScope, secrets, ctx };
  const authority = ctx.getAuthority();
  if (authority === null) {
    return makePaymentDenial("authority_error", "Online Mandate Authority is not configured", secrets, true);
  }
  const line = credential.line !== undefined ? await parseLine(credential.line, call) : await readLine(authority, credential, call);
  if ("ok" in line) return line;
  const refused = precheck(input, line, call);
  if (refused !== null) return refused;

  let granted: Awaited<ReturnType<PaymentAuthorityLike["use"]>>;
  let stampErr: PaymentDenial | null = null;
  try {
    granted = await authority.use({ handle: credential.handle, session: credential.session, scope: requiredScope });
    if (granted._tag === "granted") stampErr = await checkOnlineStamp(authority, granted, secrets, ctx);
  } catch (err) {
    const name = err instanceof Error ? err.name : "AuthorityError";
    return makePaymentDenial("authority_error", `Online authority request failed (${name})`, secrets, true);
  }
  if (granted._tag !== "granted") {
    return makePaymentDenial(granted.code, `Authority refused payment spend: ${granted.code}`, secrets);
  }
  if (stampErr !== null) return stampErr;

  const { id: mandateId, root_id: rootId, chain_digest: chainDigest } = granted;
  const same = line.mandateId === mandateId && line.rootId === rootId && (line.chainDigest ?? chainDigest) === chainDigest;
  if (!same) return brokenLine(call);
  return {
    ok: true,
    grant: {
      tier: "online",
      rail: input.rail,
      rootId,
      chainDigest,
      scope: requiredScope,
      coveredBy: granted.scope,
      amountCents: input.amountCents,
      currency: input.currency,
      ...(input.merchant !== undefined ? { merchant: input.merchant } : {}),
      depth: line.depth,
      mandateId,
      useId: granted.use_id,
      stamp: mandateStampOf(granted),
    },
    hopBudgets: line.budgets,
    offlineUseChecks: [],
  };
}

const QUEUE_WAIT_MS = 5_000;

/**
 * Run calls that share a key one after another, so a duplicate meets the record the first one left.
 * A call waits at most `waitMs` for the one ahead, so one that never settles cannot block its key.
 * The first to give up takes the place, and the others wait for it in turn.
 */
export function createKeyedQueue(waitMs = QUEUE_WAIT_MS): <T>(key: string | null, run: () => Promise<T>) => Promise<T> {
  const running = new Map<string, Promise<unknown>>();
  return async (key, run) => {
    if (key === null) return run();
    for (let ahead = running.get(key); ahead !== undefined; ahead = running.get(key)) {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const limit = new Promise<void>((resolve) => { timer = setTimeout(resolve, waitMs); });
      await Promise.race([ahead, limit]);
      clearTimeout(timer);
      if (running.get(key) === ahead) running.delete(key);
    }
    const mine = run();
    const settled = mine.catch(() => undefined);
    running.set(key, settled);
    try {
      return await mine;
    } finally {
      if (running.get(key) === settled) running.delete(key);
    }
  };
}
