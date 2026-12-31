/**
 * Clearly badged ephemeral in-memory P-256 Simulated Software Key for reviewers on
 * devices without Touch ID / YubiKey. Never persisted and never silently substituted
 * for hardware WebAuthn. Uses pure browser WebCrypto (`crypto.subtle`) directly.
 */

import {
  base64UrlEncode,
  generateUlid,
  p1363ToDer,
  sha256,
  utf8Encode,
  type MandateOfflineProof,
} from "@sibylline-labs/mandate";
import type { EnrolledPasskey, PreparedRoot } from "./webauthn.js";

/** Page origin the browser writes into `clientDataJSON`, or `https://<rpId>` when the page has an opaque origin. */
export function pageOrigin(rpId: string): string {
  const origin = typeof window !== "undefined" ? window.location?.origin : undefined;
  return origin && origin !== "null" ? origin : `https://${rpId}`;
}

/** Create an ephemeral in-memory P-256 software key for non-biometric demo use. */
export async function enrolSimulatedKey(signerName: string, rpId: string): Promise<EnrolledPasskey> {
  const cleanName = signerName.trim() || "Operator";
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  if (!jwk.x || !jwk.y) {
    throw new Error("WebCrypto failed to export simulated P-256 coordinates.");
  }
  const rawId = crypto.getRandomValues(new Uint8Array(16));
  const rawBuf = new Uint8Array(new ArrayBuffer(rawId.byteLength));
  rawBuf.set(rawId);
  return {
    mode: "simulated",
    credentialId: `sim_${base64UrlEncode(rawBuf)}`,
    rawId: rawBuf,
    rpId,
    signerName: cleanName,
    memberId: `mem_${generateUlid()}`,
    publicKeyJwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
    simulatedPrivateKey: pair.privateKey,
  };
}

/** Sign one frozen `PreparedRoot` using the ephemeral simulated P-256 key (DER ES256). */
export async function signPreparedRootSimulated(
  prepared: PreparedRoot,
  passkey: EnrolledPasskey,
): Promise<MandateOfflineProof> {
  if (!passkey.simulatedPrivateKey) {
    throw new Error("Simulated software key is missing its private CryptoKey.");
  }
  const rpIdHash = await sha256(passkey.rpId);
  const authData = new Uint8Array(new ArrayBuffer(37));
  authData.set(rpIdHash, 0);
  authData[32] = 0x05; // UP=1 (0x01) | UV=1 (0x04)
  authData[36] = 1; // signCount = 1

  const clientDataBytes = utf8Encode(
    JSON.stringify({
      type: "webauthn.get",
      challenge: prepared.digest,
      origin: pageOrigin(passkey.rpId),
      crossOrigin: false,
    }),
  );
  const clientDataHash = await sha256(clientDataBytes);
  const signedPayload = new Uint8Array(new ArrayBuffer(authData.length + clientDataHash.length));
  signedPayload.set(authData, 0);
  signedPayload.set(clientDataHash, authData.length);

  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, passkey.simulatedPrivateKey, signedPayload),
  );
  const derSig = p1363ToDer(rawSig);
  if (derSig === null) {
    throw new Error("Failed to DER-encode simulated ECDSA P-256 signature.");
  }

  return {
    version: "mandate-proof@1",
    root: {
      request: prepared.request,
      public_key_jwk: passkey.publicKeyJwk,
      webauthn: {
        rpId: passkey.rpId,
        credentialId: passkey.credentialId,
        authenticatorData: base64UrlEncode(authData),
        clientDataJSON: base64UrlEncode(clientDataBytes),
        signature: base64UrlEncode(derSig),
      },
    },
    links: [],
  };
}
