/**
 * Pure WebCrypto WebAuthn ES256 (P-256) assertion verifier.
 *
 * Enforces:
 *  - `clientData.type === "webauthn.get"`
 *  - `clientData.challenge === expectedChallenge`
 *  - exact `clientData.origin === expectedOrigin` when pinned
 *  - `authenticatorData.length >= 37`, `UP=1` (bit 0) AND `UV=1` (bit 2)
 *  - `rpIdHash === SHA-256(expectedRpId)` when pinned
 *  - ECDSA P-256 SHA-256 signature over `authenticatorData || SHA-256(clientDataJSON)`
 *
 * A `detail` names what the caller expected, never what the assertion held.
 */

import { base64UrlDecode, hexEncode, utf8Decode } from "../encoding/index.js";
import { redactSecrets, type OfflineErrorCode } from "../errors/index.js";
import { derToP1363 } from "./der.js";
import { sha256 } from "./hash.js";
import { importP256VerifyKey } from "./jwk.js";

export interface WebAuthnAssertionInput {
  readonly authenticatorData: string;
  readonly clientDataJSON: string;
  readonly signature: string;
  readonly rpId?: string;
}

export interface VerifyWebAuthnOptions {
  readonly expectedChallenge: string;
  readonly expectedRpId?: string;
  readonly expectedOrigin?: string;
  /** Accept a 64-byte raw P1363 signature when it is not valid ASN.1 DER (default false). */
  readonly allowRawP1363?: boolean;
}

export type VerifyWebAuthnResult =
  | {
      readonly ok: true;
      readonly origin: string;
      readonly rpIdHash: string;
      readonly signCount: number;
      readonly flags: number;
    }
  | {
      readonly ok: false;
      readonly code: OfflineErrorCode;
      readonly detail: string;
    };

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const MAX_WEBAUTHN_FIELD_B64 = 8192;

/** Verify a WebAuthn `webauthn.get` ES256 assertion in pure WebCrypto. */
export async function verifyWebAuthnAssertion(
  assertion: WebAuthnAssertionInput,
  publicKeyJwk: unknown,
  options: VerifyWebAuthnOptions,
): Promise<VerifyWebAuthnResult> {
  if (
    assertion.clientDataJSON.length === 0 ||
    assertion.clientDataJSON.length > MAX_WEBAUTHN_FIELD_B64 ||
    assertion.authenticatorData.length === 0 ||
    assertion.authenticatorData.length > MAX_WEBAUTHN_FIELD_B64 ||
    assertion.signature.length === 0 ||
    assertion.signature.length > MAX_WEBAUTHN_FIELD_B64
  ) {
    return { ok: false, code: "invalid_structure", detail: "WebAuthn assertion field empty or exceeds 8192 bytes" };
  }

  // 1. clientDataJSON
  const clientDataBytes = base64UrlDecode(assertion.clientDataJSON);
  if (clientDataBytes === null) {
    return { ok: false, code: "invalid_client_data", detail: "clientDataJSON is not valid base64url" };
  }
  const clientDataText = utf8Decode(clientDataBytes);
  if (clientDataText === null) {
    return { ok: false, code: "invalid_client_data", detail: "clientDataJSON is not valid UTF-8" };
  }
  let clientData: unknown;
  try {
    clientData = JSON.parse(clientDataText);
  } catch {
    return { ok: false, code: "invalid_client_data", detail: "clientDataJSON is not valid JSON" };
  }
  if (!isRecord(clientData)) {
    return { ok: false, code: "invalid_client_data", detail: "clientDataJSON must be a JSON object" };
  }
  if (clientData.type !== "webauthn.get") {
    return { ok: false, code: "invalid_client_data_type", detail: 'Expected type="webauthn.get"' };
  }
  if (clientData.challenge !== options.expectedChallenge) {
    return { ok: false, code: "challenge_mismatch", detail: "WebAuthn challenge does not match canonical root digest" };
  }
  if (typeof clientData.origin !== "string" || clientData.origin.length === 0) {
    return { ok: false, code: "invalid_client_data", detail: "clientDataJSON missing origin string" };
  }
  if (options.expectedOrigin !== undefined && clientData.origin !== options.expectedOrigin) {
    return { ok: false, code: "origin_mismatch", detail: `Expected origin=${options.expectedOrigin}` };
  }

  // 2. authenticatorData flags (UP bit 0 + UV bit 2) and rpIdHash
  const authData = base64UrlDecode(assertion.authenticatorData);
  if (authData === null || authData.length < 37) {
    return { ok: false, code: "invalid_authenticator_data", detail: "authenticatorData malformed or shorter than 37 bytes" };
  }
  const flags = authData[32]!;
  if ((flags & 0x01) === 0) {
    return { ok: false, code: "user_presence_required", detail: "WebAuthn UP (user presence) flag must be set" };
  }
  if ((flags & 0x04) === 0) {
    return { ok: false, code: "user_verification_required", detail: "WebAuthn UV (user verification) flag must be set" };
  }

  const rpIdHash = hexEncode(authData.subarray(0, 32));
  const rpToCheck = options.expectedRpId ?? assertion.rpId;
  if (rpToCheck !== undefined) {
    const expectedRpHash = hexEncode(await sha256(rpToCheck));
    if (rpIdHash !== expectedRpHash) {
      return { ok: false, code: "rp_id_mismatch", detail: `authenticatorData rpIdHash does not match the ${options.expectedRpId === undefined ? "assertion's rpId" : `expected rpId=${options.expectedRpId}`}` };
    }
  }

  // 3. Public key + ECDSA P-256 signature over authenticatorData || SHA-256(clientDataJSON)
  const key = await importP256VerifyKey(publicKeyJwk);
  if (key === null) {
    return { ok: false, code: "invalid_public_key", detail: "Invalid P-256 public key JWK" };
  }
  const rawSig = base64UrlDecode(assertion.signature);
  if (rawSig === null) {
    return { ok: false, code: "invalid_signature", detail: "WebAuthn signature is not valid base64url" };
  }
  const sigP1363 = derToP1363(rawSig, { allowRawP1363: options.allowRawP1363 ?? false });
  if (sigP1363 === null) {
    return { ok: false, code: "invalid_signature", detail: "Signature is not a valid ASN.1 DER ECDSA P-256 signature" };
  }

  const clientDataHash = await sha256(clientDataBytes);
  const signedData = new Uint8Array(new ArrayBuffer(authData.length + clientDataHash.length));
  signedData.set(authData, 0);
  signedData.set(clientDataHash, authData.length);

  let verified: boolean;
  try {
    verified = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sigP1363, signedData);
  } catch {
    return { ok: false, code: "invalid_signature", detail: "WebAuthn ECDSA signature verification error" };
  }
  if (!verified) {
    return { ok: false, code: "invalid_signature", detail: "WebAuthn ECDSA P-256 signature verification failed" };
  }

  const view = new DataView(authData.buffer, authData.byteOffset + 33, 4);
  const signCount = view.getUint32(0, false);
  return { ok: true, origin: redactSecrets(clientData.origin), rpIdHash, signCount, flags };
}
