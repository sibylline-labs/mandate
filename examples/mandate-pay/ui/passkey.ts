import { p1363ToDer } from "@sibylline-labs/mandate";
import { safeDescribeScope } from "../scopes.js";

export function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function fromBase64Url(input: string): Uint8Array<ArrayBuffer> {
  const pad = input.length % 4 === 0 ? "" : "=".repeat(4 - (input.length % 4));
  const raw = atob(input.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(new ArrayBuffer(raw.length));
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

export async function sha256Base64Url(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return toBase64Url(new Uint8Array(digest));
}

export interface P256PublicJwk {
  readonly kty: "EC";
  readonly crv: "P-256";
  readonly x: string;
  readonly y: string;
}

export interface BrowserRootRequest {
  readonly request_id: string;
  readonly principal: { readonly _tag: "member"; readonly member_id: string };
  readonly iat: number;
  readonly exp: number;
  readonly max_depth: number;
  readonly max_uses: number;
  readonly scopes: ReadonlyArray<string>;
  readonly cnf?: { readonly jwk: P256PublicJwk };
}

export interface EphemeralHolderKey {
  readonly privateKey: CryptoKey;
  readonly publicJwk: P256PublicJwk;
}

export interface EnrolledPasskey {
  readonly credentialId: string;
  readonly publicKeyJwk: P256PublicJwk;
  readonly rpId: string;
  readonly buyerId: string;
}

export async function generateEphemeralHolderKey(): Promise<EphemeralHolderKey> {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  if (!jwk.x || !jwk.y) throw new Error("Failed to export P-256 public coordinates");
  return {
    privateKey: pair.privateKey,
    publicJwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
  };
}

function passkeyStorageKey(rpId: string, buyerId: string): string {
  return `mandate_pay_passkey_v1:${rpId}:${buyerId}`;
}

export function loadEnrolledPasskey(rpId: string, buyerId: string): EnrolledPasskey | null {
  try {
    const raw = localStorage.getItem(passkeyStorageKey(rpId, buyerId));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as EnrolledPasskey;
    if (parsed.credentialId && parsed.publicKeyJwk?.x && parsed.publicKeyJwk?.y) return parsed;
    return null;
  } catch {
    return null;
  }
}

export async function enrollTouchIdPasskey(rpId: string, buyerId: string): Promise<EnrolledPasskey> {
  if (typeof navigator === "undefined" || !navigator.credentials?.create) {
    throw new Error("WebAuthn passkey creation is unavailable in this browser context");
  }
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const userId = new TextEncoder().encode(`buyer:${buyerId}`);
  const created = await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { id: rpId, name: "Mandate Pay" },
      user: {
        id: userId,
        name: `${buyerId}@mandate-pay.localhost`,
        displayName: `${buyerId} — Mandate Pay`,
      },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: {
        authenticatorAttachment: "platform",
        userVerification: "required",
        residentKey: "preferred",
      },
      timeout: 60_000,
    },
  });
  if (!(created instanceof PublicKeyCredential)) {
    throw new Error("Passkey enrollment was cancelled");
  }
  const att = created.response as AuthenticatorAttestationResponse;
  const spki = att.getPublicKey?.();
  if (!spki) {
    throw new Error("Browser did not expose ES256 SPKI public key on passkey enrollment");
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
    throw new Error("Enrolled passkey is not an EC P-256 key");
  }
  const enrolled: EnrolledPasskey = {
    credentialId: created.id,
    publicKeyJwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
    rpId,
    buyerId,
  };
  try {
    localStorage.setItem(passkeyStorageKey(rpId, buyerId), JSON.stringify(enrolled));
  } catch {
    // Non-fatal if storage restricted
  }
  return enrolled;
}

export async function signWithTouchIdPasskey(
  request: BrowserRootRequest,
  rpId: string,
  enrolled: EnrolledPasskey,
): Promise<string> {
  if (typeof navigator === "undefined" || !navigator.credentials?.get) {
    throw new Error("WebAuthn navigator.credentials.get is unavailable in this browser context");
  }
  const challengeB64 = await sha256Base64Url(canonicalJson(request));
  const challengeBytes = fromBase64Url(challengeB64);
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: challengeBytes,
      rpId,
      allowCredentials: [{ type: "public-key", id: fromBase64Url(enrolled.credentialId) }],
      userVerification: "required",
      timeout: 60_000,
    },
  });
  if (!(assertion instanceof PublicKeyCredential)) {
    throw new Error("Passkey ceremony cancelled or returned an unexpected credential type");
  }
  const response = assertion.response as AuthenticatorAssertionResponse;
  const bundle = {
    version: "mandate-proof@1",
    root: {
      request,
      public_key_jwk: enrolled.publicKeyJwk,
      webauthn: {
        rpId,
        credentialId: assertion.id,
        authenticatorData: toBase64Url(new Uint8Array(response.authenticatorData)),
        clientDataJSON: toBase64Url(new Uint8Array(response.clientDataJSON)),
        signature: toBase64Url(new Uint8Array(response.signature)),
      },
    },
    links: [],
  };
  return JSON.stringify(bundle, null, 2);
}

/**
 * Simulated Key mode for headless/non-biometric verification.
 * Produces a real WebCrypto P-256 WebAuthn assertion (UP=1, UV=1, rpIdHash, origin)
 * verified by the exact same server `verifyOfflineProof` verifier.
 */
export async function signWithSimulatedKey(
  request: BrowserRootRequest,
  rpId: string,
  origin: string,
  simKey: EphemeralHolderKey,
): Promise<string> {
  const challenge = await sha256Base64Url(canonicalJson(request));
  const rpHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId)));
  const authData = new Uint8Array(37);
  authData.set(rpHash, 0);
  authData[32] = 0x05;
  authData[36] = 1;

  const clientDataBytes = new TextEncoder().encode(
    JSON.stringify({ type: "webauthn.get", challenge, origin }),
  );
  const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
  const signedData = new Uint8Array(authData.length + clientDataHash.length);
  signedData.set(authData, 0);
  signedData.set(clientDataHash, authData.length);

  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, simKey.privateKey, signedData),
  );
  const derSig = p1363ToDer(rawSig);
  if (derSig === null) throw new Error("Failed to DER-encode the simulated key signature");

  const bundle = {
    version: "mandate-proof@1",
    root: {
      request,
      public_key_jwk: simKey.publicJwk,
      webauthn: {
        rpId,
        credentialId: "sim_webcrypto_p256",
        authenticatorData: toBase64Url(authData),
        clientDataJSON: toBase64Url(clientDataBytes),
        signature: toBase64Url(derSig),
      },
    },
    links: [],
  };
  return JSON.stringify(bundle, null, 2);
}

export async function attenuateProofInBrowser(
  proofJson: string,
  holderKey: EphemeralHolderKey,
  childTerms: {
    readonly scopes: ReadonlyArray<string>;
    readonly maxUses: number;
    readonly ttlSeconds: number;
  },
): Promise<string> {
  const parsed = JSON.parse(proofJson) as {
    version: string;
    root: { request: BrowserRootRequest; public_key_jwk: unknown; webauthn: unknown };
    links: Array<string>;
  };
  const now = Math.floor(Date.now() / 1000);
  const parentCanonical =
    parsed.links.length === 0
      ? canonicalJson(parsed.root.request)
      : new TextDecoder().decode(fromBase64Url(parsed.links[parsed.links.length - 1]!.split(".")[1]!));
  const parentDigest = await sha256Base64Url(parentCanonical);
  const payload = {
    parent_digest: parentDigest,
    iat: now,
    exp: Math.min(parsed.root.request.exp, now + childTerms.ttlSeconds),
    max_depth: Math.max(0, parsed.root.request.max_depth - parsed.links.length - 1),
    max_uses: Math.min(parsed.root.request.max_uses, childTerms.maxUses),
    scopes: [...childTerms.scopes],
  };
  const headerB64 = toBase64Url(new TextEncoder().encode(JSON.stringify({ alg: "ES256", typ: "mandate-link+jws" })));
  const payloadB64 = toBase64Url(new TextEncoder().encode(canonicalJson(payload)));
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, holderKey.privateKey, signingInput),
  );
  const jws = `${headerB64}.${payloadB64}.${toBase64Url(sig)}`;
  return JSON.stringify({ ...parsed, links: [...parsed.links, jws] }, null, 2);
}

export function describeScopePlain(scope: string): string {
  const q = scope.indexOf("?");
  const head = (q === -1 ? scope : scope.slice(0, q)).replace(/^mandate:/, "");
  const params = new URLSearchParams(q === -1 ? "" : scope.slice(q + 1));
  if (head === "brief:read") {
    return `Read brief records under ${params.get("topic") ?? "topic"}`;
  }
  if (head === "payments:spend") {
    const max = Number(params.get("max") ?? 0);
    const cur = params.get("currency") ?? "USD";
    const rail = params.get("rail");
    const major = Number.isFinite(max) ? (max / 100).toFixed(2) : "0.00";
    const merchant = params.get("merchant");
    return `Spend up to ${cur} ${major}${merchant ? ` at ${merchant}` : ""}${rail ? ` via ${rail}` : ""}`;
  }
  return safeDescribeScope(scope) ?? scope;
}

export function formatMinor(cents: number, currency = "GBP"): string {
  return `${currency} ${(cents / 100).toFixed(2)}`;
}
