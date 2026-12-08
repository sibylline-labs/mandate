/**
 * Real browser WebAuthn ES256 passkey ceremony and ephemeral WebCrypto holder keys.
 *
 * Security invariants:
 *  - Every signing key and proof stays strictly in ephemeral page memory (never localStorage).
 *  - `prepareRootCeremony()` builds one frozen `PreparedRoot` whose exact canonical bytes and
 *    digest are displayed before signing and passed unchanged to `signPreparedRoot()`.
 */

import {
  base64UrlDecode,
  base64UrlEncode,
  canonicalJson,
  canonicalScope,
  describeMandateScope,
  generateUlid,
  rootRequestDigest,
  sha256,
  type MandateOfflineProof,
  type MandateRootRequest,
  type P256PublicJwk,
} from "@sibylline-labs/mandate";
import { signPreparedRootSimulated } from "./simulated-key.js";

export type KeyMode = "hardware" | "simulated";

export interface EnrolledPasskey {
  readonly mode: KeyMode;
  readonly credentialId: string;
  readonly rawId: Uint8Array<ArrayBuffer>;
  readonly rpId: string;
  readonly signerName: string;
  readonly memberId: string;
  readonly publicKeyJwk: P256PublicJwk;
  readonly simulatedPrivateKey?: CryptoKey;
}

export interface EphemeralHolderKey {
  readonly privateKey: CryptoKey;
  readonly publicJwk: P256PublicJwk;
  readonly thumbprint: string;
}

export interface PreparedRoot {
  readonly request: MandateRootRequest;
  readonly canonical: string;
  readonly digest: string;
  readonly sentences: ReadonlyArray<{ readonly scope: string; readonly sentence: string | null }>;
}

/** Generate an ephemeral in-memory ECDSA P-256 key pair for `cnf.jwk` delegation hops & HTTP PoP. */
export async function generateEphemeralHolderKey(): Promise<EphemeralHolderKey> {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  if (!jwk.x || !jwk.y) {
    throw new Error("WebCrypto failed to export P-256 public coordinates");
  }
  const publicJwk: P256PublicJwk = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
  const digestBytes = await sha256(canonicalJson(publicJwk));
  return {
    privateKey: pair.privateKey,
    publicJwk,
    thumbprint: base64UrlEncode(digestBytes).slice(0, 16),
  };
}

/** Enrol a local ES256 (P-256) WebAuthn passkey with user verification required. */
export async function enrolBrowserPasskey(signerName: string, rpId: string): Promise<EnrolledPasskey> {
  if (typeof navigator === "undefined" || !navigator.credentials?.create) {
    throw new Error("WebAuthn is unavailable in this browser context. Open over https:// or http://localhost, or use the Simulated Software Key.");
  }
  const cleanName = signerName.trim() || "Operator";
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const userId = crypto.getRandomValues(new Uint8Array(16));
  const created = await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: "Mandate v1 Passkey Playground", id: rpId },
      user: { id: userId, name: cleanName, displayName: cleanName },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
      attestation: "none",
      timeout: 60_000,
    },
  });
  if (!(created instanceof PublicKeyCredential)) {
    throw new Error("Passkey enrolment was cancelled or returned an unexpected credential.");
  }
  const attResponse = created.response as AuthenticatorAttestationResponse;
  if (typeof attResponse.getPublicKey !== "function") {
    throw new Error("Browser does not support AuthenticatorAttestationResponse.getPublicKey().");
  }
  const spki = attResponse.getPublicKey();
  if (!spki) {
    throw new Error("Authenticator did not return an SPKI public key (expected ES256 P-256).");
  }
  const imported = await crypto.subtle.importKey(
    "spki",
    spki,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"],
  );
  const jwk = await crypto.subtle.exportKey("jwk", imported);
  if (!jwk.x || !jwk.y) {
    throw new Error("Exported passkey JWK is missing P-256 coordinates.");
  }
  const rawBytes = new Uint8Array(new ArrayBuffer(created.rawId.byteLength));
  rawBytes.set(new Uint8Array(created.rawId));
  return {
    mode: "hardware",
    credentialId: base64UrlEncode(rawBytes),
    rawId: rawBytes,
    rpId,
    signerName: cleanName,
    memberId: `mem_${generateUlid()}`,
    publicKeyJwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
  };
}

export interface RootDraftInput {
  readonly memberId: string;
  readonly scopes: ReadonlyArray<string>;
  readonly maxDepth: number;
  readonly maxUses: number;
  readonly ttlSeconds: number;
  readonly holderJwk?: P256PublicJwk;
  readonly requestId?: string;
  readonly nowSeconds?: number;
}

/** Canonicalize each line of a scope textarea, keeping invalid lines verbatim so verification flags them. */
export function normalizeScopeLines(raw: string): ReadonlyArray<string> {
  return raw
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((line) => canonicalScope(line) ?? line);
}

/** Freeze a `MandateRootRequest`, compute its canonical JSON bytes, digest, and WYSIWYS sentences. */
export async function prepareRootCeremony(draft: RootDraftInput): Promise<PreparedRoot> {
  const now = draft.nowSeconds ?? Math.floor(Date.now() / 1000);
  const ttl = Math.max(60, Math.min(86_400, Math.floor(draft.ttlSeconds) || 3600));
  const maxDepth = Math.max(0, Math.min(16, Math.floor(draft.maxDepth)));
  const maxUses = Math.max(1, Math.min(10_000, Math.floor(draft.maxUses) || 1));
  const request: MandateRootRequest = Object.freeze({
    request_id: draft.requestId ?? generateUlid(),
    iat: now,
    exp: now + ttl,
    max_depth: maxDepth,
    max_uses: maxUses,
    scopes: Object.freeze([...draft.scopes]),
    principal: Object.freeze({ _tag: "member" as const, member_id: draft.memberId }),
    ...(draft.holderJwk ? { cnf: Object.freeze({ jwk: draft.holderJwk }) } : {}),
  });
  const canonical = canonicalJson(request);
  const digest = await rootRequestDigest(request);
  const sentences = request.scopes.map((scope) => ({
    scope,
    sentence: describeMandateScope(scope),
  }));
  return Object.freeze({ request, canonical, digest, sentences });
}

/** Sign one frozen `PreparedRoot` via hardware WebAuthn (`UP=1, UV=1`) or Simulated Software Key. */
export async function signPreparedRoot(
  prepared: PreparedRoot,
  passkey: EnrolledPasskey,
): Promise<MandateOfflineProof> {
  if (passkey.mode === "simulated") {
    return signPreparedRootSimulated(prepared, passkey);
  }
  if (typeof navigator === "undefined" || !navigator.credentials?.get) {
    throw new Error("WebAuthn navigator.credentials.get is unavailable in this browser context.");
  }
  const challenge = base64UrlDecode(prepared.digest);
  if (challenge === null) {
    throw new Error("Invalid canonical root digest.");
  }
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge,
      rpId: passkey.rpId,
      allowCredentials: [{ type: "public-key", id: passkey.rawId }],
      userVerification: "required",
      timeout: 60_000,
    },
  });
  if (!(assertion instanceof PublicKeyCredential)) {
    throw new Error("Passkey assertion was cancelled or returned an unexpected credential.");
  }
  const response = assertion.response as AuthenticatorAssertionResponse;
  return {
    version: "mandate-proof@1",
    root: {
      request: prepared.request,
      public_key_jwk: passkey.publicKeyJwk,
      webauthn: {
        rpId: passkey.rpId,
        credentialId: base64UrlEncode(new Uint8Array(assertion.rawId)),
        authenticatorData: base64UrlEncode(new Uint8Array(response.authenticatorData)),
        clientDataJSON: base64UrlEncode(new Uint8Array(response.clientDataJSON)),
        signature: base64UrlEncode(new Uint8Array(response.signature)),
      },
    },
    links: [],
  };
}
