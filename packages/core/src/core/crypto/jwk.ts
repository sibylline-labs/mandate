/**
 * P-256 (ES256) JWK validation and WebCrypto import/export helpers.
 * Never allows private key scalar `d` on public JWK inputs.
 */

import { base64UrlDecode } from "../encoding/index.js";

export interface P256PublicJwk {
  readonly kty: "EC";
  readonly crv: "P-256";
  readonly x: string;
  readonly y: string;
  readonly kid?: string;
  readonly alg?: "ES256";
  readonly use?: "sig";
}

export interface P256PrivateJwk extends P256PublicJwk {
  readonly d: string;
}

export interface MandateJwks {
  readonly keys: ReadonlyArray<P256PublicJwk>;
}

const ECDSA_P256 = { name: "ECDSA", namedCurve: "P-256" } as const;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const is32ByteB64Url = (v: unknown): v is string => {
  if (typeof v !== "string" || v.length !== 43) return false;
  const bytes = base64UrlDecode(v);
  return bytes !== null && bytes.length === 32;
};

/**
 * Validate an untrusted value as a P-256 public JWK and strip to minimal public fields.
 * Fails closed (`null`) if `d` (private key material) is present or coordinates are invalid.
 */
export function normalizeP256PublicJwk(raw: unknown): P256PublicJwk | null {
  if (!isRecord(raw)) return null;
  if (raw.kty !== "EC" || raw.crv !== "P-256") return null;
  if ("d" in raw && raw.d !== undefined) return null;
  if (raw.alg !== undefined && raw.alg !== "ES256") return null;
  if (raw.use !== undefined && raw.use !== "sig") return null;
  if (raw.kid !== undefined && (typeof raw.kid !== "string" || raw.kid.length === 0 || raw.kid.length > 128)) {
    return null;
  }
  if (!is32ByteB64Url(raw.x) || !is32ByteB64Url(raw.y)) return null;
  return {
    kty: "EC",
    crv: "P-256",
    x: raw.x,
    y: raw.y,
    ...(raw.kid !== undefined ? { kid: raw.kid } : {}),
    ...(raw.alg !== undefined ? { alg: raw.alg } : {}),
    ...(raw.use !== undefined ? { use: raw.use } : {}),
  };
}

/** Validate an untrusted value as a P-256 private JWK. */
export function normalizeP256PrivateJwk(raw: unknown): P256PrivateJwk | null {
  if (!isRecord(raw)) return null;
  if (raw.kty !== "EC" || raw.crv !== "P-256") return null;
  if (!is32ByteB64Url(raw.x) || !is32ByteB64Url(raw.y) || !is32ByteB64Url(raw.d)) return null;
  return {
    kty: "EC",
    crv: "P-256",
    x: raw.x,
    y: raw.y,
    d: raw.d,
    ...(typeof raw.kid === "string" && raw.kid.length > 0 && raw.kid.length <= 128 ? { kid: raw.kid } : {}),
  };
}

/** Return `true` if `raw` is a valid public P-256 JWK (with no private `d`). */
export function isP256PublicJwk(raw: unknown): raw is P256PublicJwk {
  return normalizeP256PublicJwk(raw) !== null;
}

/** Import a public P-256 JWK as a non-extractable WebCrypto verification key, or `null`. */
export async function importP256VerifyKey(raw: unknown): Promise<CryptoKey | null> {
  const jwk = normalizeP256PublicJwk(raw);
  if (jwk === null) return null;
  try {
    return await crypto.subtle.importKey(
      "jwk",
      { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
      ECDSA_P256,
      false,
      ["verify"],
    );
  } catch {
    return null;
  }
}

/** Import a private P-256 JWK as a WebCrypto signing key, or `null`. */
export async function importP256SignKey(raw: unknown): Promise<CryptoKey | null> {
  const jwk = normalizeP256PrivateJwk(raw);
  if (jwk === null) return null;
  try {
    return await crypto.subtle.importKey(
      "jwk",
      { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d },
      ECDSA_P256,
      false,
      ["sign"],
    );
  } catch {
    return null;
  }
}

/** Generate an extractable ES256 (P-256) WebCrypto key pair. */
export async function generateP256KeyPair(): Promise<CryptoKeyPair> {
  const pair = await crypto.subtle.generateKey(ECDSA_P256, true, ["sign", "verify"]);
  if (!("privateKey" in pair) || !("publicKey" in pair)) {
    throw new TypeError("WebCrypto ECDSA generateKey did not return a CryptoKeyPair");
  }
  return pair;
}

/** Export a CryptoKey's public coordinates as a minimal `P256PublicJwk`. */
export async function exportPublicJwk(
  publicKey: CryptoKey,
  meta?: { readonly kid?: string; readonly alg?: "ES256"; readonly use?: "sig" },
): Promise<P256PublicJwk> {
  const exported = await crypto.subtle.exportKey("jwk", publicKey);
  const normalized = normalizeP256PublicJwk({
    kty: exported.kty,
    crv: exported.crv,
    x: exported.x,
    y: exported.y,
    ...meta,
  });
  if (normalized === null) {
    throw new TypeError("exportPublicJwk: key is not a P-256 public key");
  }
  return normalized;
}

/** Export a CryptoKey's private coordinates as a `P256PrivateJwk`. */
export async function exportPrivateJwk(privateKey: CryptoKey, kid?: string): Promise<P256PrivateJwk> {
  const exported = await crypto.subtle.exportKey("jwk", privateKey);
  const normalized = normalizeP256PrivateJwk({
    kty: exported.kty,
    crv: exported.crv,
    x: exported.x,
    y: exported.y,
    d: exported.d,
    ...(kid !== undefined ? { kid } : {}),
  });
  if (normalized === null) {
    throw new TypeError("exportPrivateJwk: key is not a P-256 private key");
  }
  return normalized;
}
