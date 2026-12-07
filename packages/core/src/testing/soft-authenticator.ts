/**
 * Pure WebCrypto P-256 software WebAuthn authenticator for tests, local dev,
 * and deterministic golden vector generation.
 */

import {
  base64UrlEncode,
  exportPublicJwk,
  generateP256KeyPair,
  MANDATE_OFFLINE_PROOF_VERSION,
  p1363ToDer,
  rootRequestDigest,
  sha256,
  utf8Encode,
  type MandateOfflineProof,
  type MandateOfflineWebAuthn,
  type MandateRootRequest,
  type P256PublicJwk,
  type WebAuthnAssertion,
} from "../core/index.js";

export interface SoftAuthenticatorOptions {
  readonly rpId?: string;
  readonly origin?: string;
  readonly credentialId?: string;
  readonly keyPair?: CryptoKeyPair;
}

export interface SignAssertionOverrides {
  readonly rpId?: string;
  readonly origin?: string;
  readonly type?: string;
  /** Bitmask for authenticatorData flags (default `0x05`: UP=1, UV=1). */
  readonly flags?: number;
  readonly signCount?: number;
  /** Emit 64-byte raw P1363 instead of ASN.1 DER when `true`. */
  readonly rawP1363?: boolean;
}

export interface SoftAuthenticator {
  readonly rpId: string;
  readonly origin: string;
  readonly credentialId: string;
  readonly publicKeyJwk: P256PublicJwk;
  readonly signChallenge: (challenge: string, overrides?: SignAssertionOverrides) => Promise<MandateOfflineWebAuthn>;
  readonly signChallengeContract: (challenge: string, overrides?: SignAssertionOverrides) => Promise<WebAuthnAssertion>;
  readonly signRootProof: (request: MandateRootRequest, overrides?: SignAssertionOverrides) => Promise<MandateOfflineProof>;
}

/** Create a pure WebCrypto P-256 software WebAuthn authenticator. */
export async function createSoftAuthenticator(options: SoftAuthenticatorOptions = {}): Promise<SoftAuthenticator> {
  const rpId = options.rpId ?? "mandate.example";
  const origin = options.origin ?? `https://${rpId}`;
  const credentialId = options.credentialId ?? base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)));
  const keyPair = options.keyPair ?? (await generateP256KeyPair());
  const publicKeyJwk = await exportPublicJwk(keyPair.publicKey);
  let counter = 1;

  async function signChallenge(challenge: string, overrides: SignAssertionOverrides = {}): Promise<MandateOfflineWebAuthn> {
    const effectiveRpId = overrides.rpId ?? rpId;
    const effectiveOrigin = overrides.origin ?? origin;
    const effectiveFlags = overrides.flags ?? 0x05; // UP=1 | UV=1
    const effectiveCount = overrides.signCount ?? counter++;

    const rpHash = await sha256(effectiveRpId);
    const authData = new Uint8Array(new ArrayBuffer(37));
    authData.set(rpHash, 0);
    authData[32] = effectiveFlags;
    new DataView(authData.buffer).setUint32(33, effectiveCount, false);

    const clientDataBytes = utf8Encode(
      JSON.stringify({
        type: overrides.type ?? "webauthn.get",
        challenge,
        origin: effectiveOrigin,
      }),
    );
    const clientDataHash = await sha256(clientDataBytes);
    const signedData = new Uint8Array(new ArrayBuffer(authData.length + clientDataHash.length));
    signedData.set(authData, 0);
    signedData.set(clientDataHash, authData.length);

    const rawSig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, signedData));
    const finalSig = overrides.rawP1363 ? rawSig : p1363ToDer(rawSig)!;

    return {
      rpId: effectiveRpId,
      credentialId,
      authenticatorData: base64UrlEncode(authData),
      clientDataJSON: base64UrlEncode(clientDataBytes),
      signature: base64UrlEncode(finalSig),
    };
  }

  async function signChallengeContract(challenge: string, overrides?: SignAssertionOverrides): Promise<WebAuthnAssertion> {
    const wa = await signChallenge(challenge, overrides);
    return {
      credential_id: wa.credentialId,
      client_data_json: wa.clientDataJSON,
      authenticator_data: wa.authenticatorData,
      signature: wa.signature,
    };
  }

  async function signRootProof(request: MandateRootRequest, overrides?: SignAssertionOverrides): Promise<MandateOfflineProof> {
    const digest = await rootRequestDigest(request);
    const webauthn = await signChallenge(digest, overrides);
    return {
      version: MANDATE_OFFLINE_PROOF_VERSION,
      root: {
        request,
        public_key_jwk: publicKeyJwk,
        webauthn,
      },
      links: [],
    };
  }

  return {
    rpId,
    origin,
    credentialId,
    publicKeyJwk,
    signChallenge,
    signChallengeContract,
    signRootProof,
  };
}
