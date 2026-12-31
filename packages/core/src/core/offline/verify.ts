/**
 * Tier 1 stateless offline verifier for `mandate-proof@1` bundles.
 *
 * Verifies:
 *  1. Structural bounds and registry compliance of root request scopes
 *  2. WebAuthn ES256 P-256 passkey assertion (UP=1, UV=1, challenge, rpIdHash, origin)
 *     by a passkey in `enrolledRootKeys`, or any passkey under `allowUnenrolledRoot`
 *  3. Monotonic delegation chain (`cnf.jwk` ES256 `mandate-link+jws` links, `parent_digest`,
 *     strictly decreasing `max_depth`, non-increasing `exp` and `max_uses`, `narrowsAll`)
 *  4. Direct-root-only enforcement (`max_depth === 0` and zero links)
 *  5. Expiry (`now < root.exp` and `now < leaf.exp`) and optional `requiredScope` coverage
 */

import {
  isMandateCnf,
  isMandateDigest,
  isMandatePrincipal,
  isMandateRootRequest,
  isMandateScopeList,
  isMaxDepth,
  isMaxUses,
  isNumericDate,
  mandateChainDigest,
  rootRequestDigest,
} from "../claims/index.js";
import { hasOnlyKeys, PROOF_JWS_HEADER_KEYS, PUBLIC_JWK_KEYS } from "../claims/closed.js";
import {
  isP256PublicJwk,
  sha256Base64Url,
  verifyCompactEs256Jws,
  verifyWebAuthnAssertion,
  type P256PublicJwk,
} from "../crypto/index.js";
import { canonicalJson } from "../encoding/index.js";
import type { OfflineErrorCode } from "../errors/index.js";
import {
  coveringScope,
  decodeRegisteredScope,
  MANDATE_REGISTRY,
  narrowsAll,
  type MandateNarrowsCtx,
} from "../scope/index.js";
import { LINK_KEYS, OFFLINE_WEBAUTHN_KEYS, PROOF_KEYS, ROOT_KEYS } from "./keys.js";
import { refuseRootKey } from "./root-keys.js";
import {
  MANDATE_LINK_JWS_TYP,
  MANDATE_OFFLINE_PROOF_VERSION,
  type EffectiveLeafTerms,
  type MandateOfflineLinkPayload,
  type VerifyCheck,
  type VerifyOfflineProofOptions,
  type VerifyOfflineProofResult,
} from "./types.js";

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

function parseLinkPayload(raw: Record<string, unknown>): MandateOfflineLinkPayload | null {
  if (
    !hasOnlyKeys(raw, LINK_KEYS) ||
    !isMandateDigest(raw.parent_digest) ||
    !isNumericDate(raw.iat) ||
    !isNumericDate(raw.exp) ||
    !isMaxDepth(raw.max_depth) ||
    !isMaxUses(raw.max_uses) ||
    !isMandateScopeList(raw.scopes)
  ) {
    return null;
  }
  if (raw.cnf !== undefined && !isMandateCnf(raw.cnf)) return null;
  if (raw.principal !== undefined && !isMandatePrincipal(raw.principal)) return null;
  return raw as unknown as MandateOfflineLinkPayload;
}

function hasDirectRootOnly(scopes: ReadonlyArray<string>, ctx: MandateNarrowsCtx): string | null {
  const registry = ctx.registry ?? MANDATE_REGISTRY;
  for (const s of scopes) {
    const decoded = decodeRegisteredScope(s, registry);
    if (decoded?.entry.direct_root_only) return decoded.verb;
  }
  return null;
}

function allScopesRegistered(scopes: ReadonlyArray<string>, ctx: MandateNarrowsCtx): string | null {
  const registry = ctx.registry ?? MANDATE_REGISTRY;
  for (const s of scopes) {
    if (decodeRegisteredScope(s, registry) === null) return s;
  }
  return null;
}

/** Verify a `mandate-proof@1` bundle in pure WebCrypto with zero network calls. */
export async function verifyOfflineProof(
  proof: unknown,
  options: VerifyOfflineProofOptions = {},
): Promise<VerifyOfflineProofResult> {
  const checks: Array<VerifyCheck> = [];
  const fail = (name: string, code: OfflineErrorCode, detail: string): VerifyOfflineProofResult => {
    checks.push({ name, ok: false, detail });
    return { ok: false, code, detail, checks };
  };
  const pass = (name: string, detail: string): void => {
    checks.push({ name, ok: true, detail });
  };

  if (!isRecord(proof) || proof.version !== MANDATE_OFFLINE_PROOF_VERSION) {
    return fail("format", "invalid_format", `Expected version "${MANDATE_OFFLINE_PROOF_VERSION}"`);
  }
  pass("format", MANDATE_OFFLINE_PROOF_VERSION);

  const root = proof.root;
  const linksRaw = proof.links;
  if (!isRecord(root) || !Array.isArray(linksRaw)) {
    return fail("structure", "invalid_structure", "Missing root object or links array");
  }
  if (!hasOnlyKeys(proof, PROOF_KEYS) || !hasOnlyKeys(root, ROOT_KEYS)) {
    return fail("structure", "invalid_structure", "Undeclared key on the proof or root object");
  }
  if (!isMandateRootRequest(root.request)) {
    return fail("root.request", "invalid_structure", "Malformed or undeclared root.request claims");
  }
  if (root.request.iat > root.request.exp) {
    return fail("root.timestamps", "invalid_structure", "root.request.iat exceeds exp");
  }
  if (!isRecord(root.webauthn)) {
    return fail("root.webauthn", "invalid_structure", "Missing root.webauthn assertion");
  }
  const wa = root.webauthn;
  if (
    !hasOnlyKeys(wa, OFFLINE_WEBAUTHN_KEYS) ||
    typeof wa.credentialId !== "string" ||
    typeof wa.authenticatorData !== "string" ||
    typeof wa.clientDataJSON !== "string" ||
    typeof wa.signature !== "string" ||
    (wa.rpId !== undefined && typeof wa.rpId !== "string")
  ) {
    return fail("root.webauthn", "invalid_structure", "Malformed or undeclared root.webauthn fields");
  }
  const rootJwk = root.public_key_jwk;
  if (isRecord(rootJwk) && isP256PublicJwk(rootJwk) && !hasOnlyKeys(rootJwk, PUBLIC_JWK_KEYS)) {
    return fail("root.public_key_jwk", "invalid_structure", "Undeclared member on root.public_key_jwk");
  }

  const narrowsCtx: MandateNarrowsCtx = {
    registry: options.registry ?? MANDATE_REGISTRY,
    refContains: options.refContains ?? options.workRefContains,
  };

  const badRootScope = allScopesRegistered(root.request.scopes, narrowsCtx);
  if (badRootScope !== null) {
    return fail("root.scopes", "scope_unregistered", `Unregistered or invalid root scope: ${badRootScope}`);
  }
  const directRootVerb = hasDirectRootOnly(root.request.scopes, narrowsCtx);
  if (directRootVerb !== null && (root.request.max_depth !== 0 || linksRaw.length !== 0)) {
    return fail("root.direct_root_only", "direct_root_only", `Verb ${directRootVerb} requires max_depth=0 and zero links`);
  }

  // 1. Canonical root digest & WebAuthn ES256 assertion verification
  const rootDigest = await rootRequestDigest(root.request);
  const waResult = await verifyWebAuthnAssertion(
    {
      authenticatorData: wa.authenticatorData,
      clientDataJSON: wa.clientDataJSON,
      signature: wa.signature,
      ...(wa.rpId !== undefined ? { rpId: wa.rpId } : {}),
    },
    root.public_key_jwk,
    {
      expectedChallenge: rootDigest,
      ...(options.expectedRpId !== undefined ? { expectedRpId: options.expectedRpId } : {}),
      ...(options.expectedOrigin !== undefined ? { expectedOrigin: options.expectedOrigin } : {}),
      ...(options.allowRawP1363 !== undefined ? { allowRawP1363: options.allowRawP1363 } : {}),
    },
  );
  if (!waResult.ok) {
    return fail("root.webauthn", waResult.code, waResult.detail);
  }
  pass("root.webauthn", `UP=1 UV=1 origin=${waResult.origin}`);

  const refusal = await refuseRootKey(
    root.public_key_jwk as P256PublicJwk,
    { credentialId: wa.credentialId, principal: root.request.principal },
    options,
  );
  if (refusal !== null) return fail("root.enrolled", "root_key_not_enrolled", refusal);
  pass("root.enrolled", options.enrolledRootKeys === undefined ? "any passkey accepted" : "signed by an enrolled passkey");

  // 2. Depth bound before walking links
  if (linksRaw.length > root.request.max_depth) {
    return fail("chain.depth", "depth_exceeded", `Chain length ${linksRaw.length} exceeds root max_depth ${root.request.max_depth}`);
  }

  // 3. Walk and verify every ES256 JWS delegation link
  const digests: Array<string> = [rootDigest];
  const decodedLinks: Array<MandateOfflineLinkPayload> = [];
  let parent: EffectiveLeafTerms = {
    iat: root.request.iat,
    exp: root.request.exp,
    max_depth: root.request.max_depth,
    max_uses: root.request.max_uses,
    scopes: root.request.scopes,
    ...(root.request.cnf !== undefined ? { cnf: root.request.cnf } : {}),
    principal: root.request.principal,
  };
  let parentDigest = rootDigest;

  for (let i = 0; i < linksRaw.length; i++) {
    const hop = `links[${i}]`;
    if (parent.max_depth === 0) {
      return fail(hop, "depth_exceeded", "Parent max_depth is 0 and cannot delegate further");
    }
    if (parent.cnf === undefined) {
      return fail(hop, "missing_cnf_jwk", "Parent hop does not bind a cnf.jwk delegation key");
    }

    const jwsResult = await verifyCompactEs256Jws(linksRaw[i], parent.cnf.jwk, { expectedTyp: MANDATE_LINK_JWS_TYP });
    if (!jwsResult.ok) {
      return fail(hop, jwsResult.code, jwsResult.detail);
    }

    const link = hasOnlyKeys(jwsResult.header, PROOF_JWS_HEADER_KEYS) ? parseLinkPayload(jwsResult.payload) : null;
    if (link === null || link.iat > link.exp) {
      return fail(hop, "invalid_structure", "Malformed or undeclared delegation link claims");
    }
    if (link.parent_digest !== parentDigest) {
      return fail(hop, "chain_link_broken", "Link parent_digest does not match parent canonical digest");
    }

    const badLinkScope = allScopesRegistered(link.scopes, narrowsCtx);
    if (badLinkScope !== null) {
      return fail(hop, "scope_unregistered", `Unregistered or invalid link scope: ${badLinkScope}`);
    }
    const directLinkVerb = hasDirectRootOnly(link.scopes, narrowsCtx);
    if (directLinkVerb !== null) {
      return fail(hop, "direct_root_only", `Direct-root-only verb ${directLinkVerb} cannot appear in a child link`);
    }

    if (link.max_depth >= parent.max_depth) {
      return fail(hop, "widened", `Link max_depth (${link.max_depth}) must be strictly less than parent (${parent.max_depth})`);
    }
    if (link.exp > parent.exp) {
      return fail(hop, "widened", `Link exp (${link.exp}) exceeds parent exp (${parent.exp})`);
    }
    if (link.max_uses > parent.max_uses) {
      return fail(hop, "widened", `Link max_uses (${link.max_uses}) exceeds parent max_uses (${parent.max_uses})`);
    }
    if (!narrowsAll(parent.scopes, link.scopes, narrowsCtx)) {
      return fail(hop, "widened", "Link scopes are not narrowed from parent scopes");
    }

    const linkDigest = await sha256Base64Url(canonicalJson(link));
    digests.push(linkDigest);
    decodedLinks.push(link);
    parent = link;
    parentDigest = linkDigest;
    pass(hop, `verified link ${i + 1}/${linksRaw.length} (max_depth=${link.max_depth})`);
  }

  // 4. Expiry check against wall clock or injected `now`
  const now = options.now ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(now) || now >= root.request.exp || now >= parent.exp) {
    return fail("expiry", "expired", `Mandate expired at ${Math.min(root.request.exp, parent.exp)} (now=${now})`);
  }
  pass("expiry", `valid until ${parent.exp}`);

  // 5. Optional required scope coverage check
  let coveredBy: string | null = null;
  if (options.requiredScope !== undefined) {
    coveredBy = coveringScope(parent.scopes, options.requiredScope, narrowsCtx);
    if (coveredBy === null) {
      return fail("scope", "not_covered", "Leaf mandate scopes do not cover requested scope");
    }
    pass("scope", `covered by ${coveredBy}`);
  }

  const chainDigest = await mandateChainDigest(digests);
  return {
    ok: true,
    checks,
    rootDigest,
    chainDigest,
    depth: decodedLinks.length,
    root: root.request,
    links: decodedLinks,
    leaf: parent,
    coveredBy,
  };
}
