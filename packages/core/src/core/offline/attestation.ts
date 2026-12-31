/**
 * Compatibility verifier for `mandate-offline-proof@1` human + agent attestation bundles.
 */

import {
  isP256PublicJwk,
  sha256,
  sha256Hex,
  verifyCompactEs256Jws,
  verifyWebAuthnAssertion,
} from "../crypto/index.js";
import { hasOnlyKeys, PUBLIC_JWK_KEYS } from "../claims/closed.js";
import { exceedsJsonDepth } from "../encoding/canonical-json.js";
import { base64UrlEncode, canonicalJson, hexEncode } from "../encoding/index.js";
import type { OfflineErrorCode } from "../errors/index.js";
import { BUNDLE_KEYS, CHILD_KEYS, LEGACY_ROOT_KEYS, OFFLINE_WEBAUTHN_KEYS } from "./keys.js";
import {
  MANDATE_LEGACY_PROOF_VERSION,
  type VerifyAttestationResult,
  type VerifyCheck,
} from "./types.js";

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** Levels of nesting a legacy root may use, itself included. */
const MAX_ROOT_DEPTH = 256;

export interface VerifyAttestationOptions {
  readonly expectedRpId?: string;
  readonly expectedOrigin?: string;
}

/** Verify a `mandate-offline-proof@1` attestation bundle in pure WebCrypto. */
export async function verifyAttestationBundle(
  bundle: unknown,
  options: VerifyAttestationOptions = {},
): Promise<VerifyAttestationResult> {
  const checks: Array<VerifyCheck> = [];
  const fail = (name: string, code: OfflineErrorCode, detail: string): VerifyAttestationResult => {
    checks.push({ name, ok: false, detail });
    return { ok: false, code, detail, checks };
  };
  const pass = (name: string, detail: string): void => {
    checks.push({ name, ok: true, detail });
  };

  if (!isRecord(bundle) || bundle.version !== MANDATE_LEGACY_PROOF_VERSION) {
    return fail("format", "invalid_format", `Expected version "${MANDATE_LEGACY_PROOF_VERSION}"`);
  }
  pass("format", MANDATE_LEGACY_PROOF_VERSION);

  const root = bundle.root;
  if (!isRecord(root) || !isRecord(root.payload) || !isRecord(root.webauthn) || !isRecord(root.public_key_jwk)) {
    return fail("root.structure", "invalid_structure", "Missing root.payload, root.webauthn, or root.public_key_jwk");
  }

  if (
    !hasOnlyKeys(bundle, BUNDLE_KEYS) ||
    !hasOnlyKeys(root, LEGACY_ROOT_KEYS) ||
    !hasOnlyKeys(root.webauthn, OFFLINE_WEBAUTHN_KEYS) ||
    (isP256PublicJwk(root.public_key_jwk) && !hasOnlyKeys(root.public_key_jwk, PUBLIC_JWK_KEYS))
  ) {
    return fail("root.structure", "invalid_structure", "Undeclared key on the bundle, root, or root.webauthn");
  }

  if (exceedsJsonDepth(root, MAX_ROOT_DEPTH)) {
    return fail("root.structure", "invalid_structure", `Root nests more than ${MAX_ROOT_DEPTH} levels deep`);
  }

  const computedHash = await sha256(canonicalJson(root.payload));
  const computedHex = hexEncode(computedHash);
  if (root.statement_sha256 !== computedHex) {
    return fail("root.statement_sha256", "digest_mismatch", `Mismatch: expected ${computedHex}`);
  }
  pass("root.statement_sha256", computedHex);

  const wa = root.webauthn;
  if (
    typeof wa.authenticatorData !== "string" ||
    typeof wa.clientDataJSON !== "string" ||
    typeof wa.signature !== "string" ||
    (wa.rpId !== undefined && typeof wa.rpId !== "string")
  ) {
    return fail("root.webauthn", "invalid_structure", "Malformed root.webauthn fields");
  }

  const waRes = await verifyWebAuthnAssertion(
    {
      authenticatorData: wa.authenticatorData,
      clientDataJSON: wa.clientDataJSON,
      signature: wa.signature,
      ...(wa.rpId !== undefined ? { rpId: wa.rpId } : {}),
    },
    root.public_key_jwk,
    {
      expectedChallenge: base64UrlEncode(computedHash),
      ...(options.expectedRpId !== undefined ? { expectedRpId: options.expectedRpId } : {}),
      ...(options.expectedOrigin !== undefined ? { expectedOrigin: options.expectedOrigin } : {}),
    },
  );
  if (!waRes.ok) {
    return fail("root.webauthn", waRes.code, waRes.detail);
  }
  pass("root.webauthn", `UP=1 UV=1 origin=${waRes.origin}`);

  if (bundle.child_attestation !== undefined) {
    const child = bundle.child_attestation;
    if (!isRecord(child) || typeof child.jws !== "string" || !isRecord(child.public_key_jwk)) {
      return fail("child.structure", "invalid_structure", "Missing child_attestation.jws or public_key_jwk");
    }
    if (
      !hasOnlyKeys(child, CHILD_KEYS) ||
      (isP256PublicJwk(child.public_key_jwk) && !hasOnlyKeys(child.public_key_jwk, PUBLIC_JWK_KEYS))
    ) {
      return fail("child.structure", "invalid_structure", "Undeclared key on child_attestation");
    }
    // No `expectedTyp`: the format never fixed a `typ`, so released bundles may carry any or none. `parent_digest`
    // and `statement_sha256` below bind the token to this root, and `checks` reports the `typ`.
    const jwsRes = await verifyCompactEs256Jws(child.jws, child.public_key_jwk);
    if (!jwsRes.ok) {
      return fail("child.jws", jwsRes.code, jwsRes.detail);
    }
    pass("child.jws", `Valid ES256 JWS (typ=${jwsRes.header.typ ?? "JWT"})`);

    const expectedRootDigest = await sha256Hex(canonicalJson(root));
    if (jwsRes.payload.parent_digest !== expectedRootDigest) {
      return fail("child.chain_link", "chain_link_broken", "Child parent_digest does not match canonical root digest");
    }
    if (jwsRes.payload.statement_sha256 !== computedHex) {
      return fail("child.statement_sha256", "digest_mismatch", "Child statement_sha256 does not match root");
    }
    pass("child.chain_link", `Chained to root ${expectedRootDigest.slice(0, 16)}…`);
    return { ok: true, checks, rootPayload: root.payload, childPayload: jwsRes.payload };
  }

  return { ok: true, checks, rootPayload: root.payload, childPayload: null };
}
