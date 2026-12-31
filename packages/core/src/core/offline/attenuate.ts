/**
 * Monotonic offline attenuation: sign a narrower `mandate-link+jws` hop onto a
 * verified `mandate-proof@1` bundle using the current leaf's `cnf.jwk` private key.
 */

import { isMandateCnf, isMandatePrincipal, isMandateScopeList, isMaxDepth, isMaxUses, isNumericDate } from "../claims/index.js";
import { hasOnlyKeys } from "../claims/closed.js";
import {
  importP256SignKey,
  normalizeP256PrivateJwk,
  sha256Base64Url,
  signCompactEs256Jws,
  type P256PrivateJwk,
} from "../crypto/index.js";
import { canonicalJson } from "../encoding/index.js";
import { MANDATE_REGISTRY, narrowsAll, type MandateNarrowsCtx } from "../scope/index.js";
import { ATTENUATE_TERMS_KEYS } from "./keys.js";
import {
  MANDATE_LINK_JWS_TYP,
  type AttenuateOfflineResult,
  type AttenuateOfflineTerms,
  type MandateOfflineLinkPayload,
  type MandateOfflineProof,
  type VerifyOfflineProofOptions,
} from "./types.js";
import { verifyOfflineProof } from "./verify.js";

/**
 * Verify `parentProof`, validate monotonic narrowing of `terms`, and sign a new
 * `mandate-link+jws` delegation hop with `parentPrivateKey`.
 *
 * Attenuation grants nothing, so it does not require `enrolledRootKeys`. Whoever verifies the child decides
 * whose root it accepts. Keys are still enforced when given.
 */
export async function attenuateOfflineProof(
  parentProof: MandateOfflineProof,
  parentPrivateKey: P256PrivateJwk | CryptoKey,
  terms: AttenuateOfflineTerms,
  callerOptions: VerifyOfflineProofOptions = {},
): Promise<AttenuateOfflineResult> {
  const options: VerifyOfflineProofOptions = { ...callerOptions, allowUnenrolledRoot: true };
  if (!hasOnlyKeys({ ...terms }, ATTENUATE_TERMS_KEYS)) {
    return { ok: false, code: "invalid_structure", detail: "Undeclared key on the child terms" };
  }
  const verified = await verifyOfflineProof(parentProof, options);
  if (!verified.ok) {
    return { ok: false, code: verified.code, detail: verified.detail };
  }

  const leaf = verified.leaf;
  if (leaf.max_depth === 0) {
    return { ok: false, code: "depth_exceeded", detail: "Parent leaf has max_depth=0 and cannot delegate" };
  }
  if (leaf.cnf === undefined) {
    return { ok: false, code: "missing_cnf_jwk", detail: "Parent leaf binds no cnf.jwk delegation key" };
  }

  let signKey: CryptoKey;
  if (typeof CryptoKey !== "undefined" && parentPrivateKey instanceof CryptoKey) {
    signKey = parentPrivateKey;
  } else {
    const normalized = normalizeP256PrivateJwk(parentPrivateKey);
    if (normalized === null) {
      return { ok: false, code: "invalid_public_key", detail: "Invalid P-256 private JWK" };
    }
    if (normalized.x !== leaf.cnf.jwk.x || normalized.y !== leaf.cnf.jwk.y) {
      return { ok: false, code: "invalid_signature", detail: "Private key does not match parent leaf cnf.jwk" };
    }
    const imported = await importP256SignKey(normalized);
    if (imported === null) {
      return { ok: false, code: "invalid_public_key", detail: "Could not import P-256 private JWK" };
    }
    signKey = imported;
  }

  const now = options.now ?? Math.floor(Date.now() / 1000);
  const iat = terms.iat ?? now;
  const exp = terms.exp ?? leaf.exp;
  const maxDepth = terms.max_depth ?? leaf.max_depth - 1;
  const maxUses = terms.max_uses ?? leaf.max_uses;

  if (!isNumericDate(iat) || !isNumericDate(exp) || iat > exp) {
    return { ok: false, code: "invalid_structure", detail: "Invalid iat/exp timestamps" };
  }
  if (!isMaxDepth(maxDepth) || !isMaxUses(maxUses) || !isMandateScopeList(terms.scopes)) {
    return { ok: false, code: "invalid_structure", detail: "Invalid max_depth, max_uses, or scopes" };
  }
  if (terms.cnf !== undefined && !isMandateCnf(terms.cnf)) {
    return { ok: false, code: "invalid_public_key", detail: "Invalid child cnf.jwk" };
  }
  if (terms.principal !== undefined && !isMandatePrincipal(terms.principal)) {
    return { ok: false, code: "invalid_structure", detail: "Invalid child principal" };
  }

  const narrowsCtx: MandateNarrowsCtx = {
    registry: options.registry ?? MANDATE_REGISTRY,
    refContains: options.refContains ?? options.workRefContains,
  };

  if (maxDepth >= leaf.max_depth || exp > leaf.exp || maxUses > leaf.max_uses || !narrowsAll(leaf.scopes, terms.scopes, narrowsCtx)) {
    return { ok: false, code: "widened", detail: "Child terms widen parent mandate" };
  }
  if (now >= exp) {
    return { ok: false, code: "expired", detail: "Child exp is already in the past" };
  }

  const parentObject =
    verified.links.length === 0 ? verified.root : verified.links[verified.links.length - 1]!;
  const parentDigest = await sha256Base64Url(canonicalJson(parentObject));

  const payload: MandateOfflineLinkPayload = {
    parent_digest: parentDigest,
    iat,
    exp,
    max_depth: maxDepth,
    max_uses: maxUses,
    scopes: terms.scopes,
    ...(terms.cnf !== undefined ? { cnf: terms.cnf } : {}),
    ...(terms.principal !== undefined ? { principal: terms.principal } : {}),
  };

  const linkJws = await signCompactEs256Jws(payload as unknown as Record<string, unknown>, signKey, {
    typ: MANDATE_LINK_JWS_TYP,
  });
  const linkDigest = await sha256Base64Url(canonicalJson(payload));
  const nextProof: MandateOfflineProof = {
    version: parentProof.version,
    root: parentProof.root,
    links: [...parentProof.links, linkJws],
  };

  const selfCheck = await verifyOfflineProof(nextProof, options);
  if (!selfCheck.ok) {
    return { ok: false, code: selfCheck.code, detail: selfCheck.detail };
  }
  return { ok: true, proof: nextProof, linkJws, parentDigest, linkDigest };
}
