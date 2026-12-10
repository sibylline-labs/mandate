/**
 * Pure WebCrypto RS256 JWKS auth provider for Crossmint custom-token authentication.
 *
 * Crossmint payment-method and order-intent endpoints verify end-user JWTs against
 * an integrator-published JWKS (`alg: "RS256"`). Zero `node:crypto` imports: runs
 * identically in Node >= 20, Bun, Cloudflare Workers (`workerd`), and browsers.
 */

import { base64UrlDecode, base64UrlEncode, utf8Decode, utf8Encode } from "@sibylline-labs/mandate";

export interface Rs256PublicJwk {
  readonly kty: "RSA";
  readonly use: "sig";
  readonly alg: "RS256";
  readonly kid: string;
  readonly n: string;
  readonly e: string;
}

export interface Rs256Jwks {
  readonly keys: ReadonlyArray<Rs256PublicJwk>;
}

export interface Rs256AuthContext {
  readonly subject?: string;
  readonly email?: string;
  readonly extraClaims?: Readonly<Record<string, unknown>>;
}

export interface Rs256JwtAuthProviderOptions {
  readonly issuer: string;
  readonly kid: string;
  readonly privateKey: CryptoKey | JsonWebKey;
  readonly publicKey?: CryptoKey | JsonWebKey;
  readonly subject: string;
  readonly email?: string;
  readonly ttlSeconds?: number;
  readonly now?: () => number;
}

export interface Rs256JwtAuthProvider {
  readonly issuer: string;
  readonly kid: string;
  readonly getUserJwt: (ctx?: Rs256AuthContext) => Promise<string>;
  readonly jwks: () => Promise<Rs256Jwks>;
  readonly verifyUserJwt: (jwt: string, expectedSubject?: string) => Promise<Record<string, unknown> | null>;
}

const RSA_PARAMS = {
  name: "RSASSA-PKCS1-v1_5",
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: "SHA-256",
} as const;

const RSA_IMPORT_ALGO = {
  name: "RSASSA-PKCS1-v1_5",
  hash: "SHA-256",
} as const;

/** Generate an extractable 2048-bit RS256 CryptoKeyPair using WebCrypto. */
export async function generateRs256KeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(RSA_PARAMS, true, ["sign", "verify"]);
}

/** Export a public-only RS256 JWK (omits all private RSA components). */
export async function exportRs256PublicJwk(
  key: CryptoKey | JsonWebKey,
  kid: string,
): Promise<Rs256PublicJwk> {
  if (typeof kid !== "string" || kid.trim().length === 0) {
    throw new TypeError("exportRs256PublicJwk: kid must be a non-empty string");
  }
  const raw = key instanceof CryptoKey ? await crypto.subtle.exportKey("jwk", key) : key;
  if (raw.kty !== "RSA" || typeof raw.n !== "string" || typeof raw.e !== "string") {
    throw new TypeError("exportRs256PublicJwk: key is not a valid RSA JWK");
  }
  return {
    kty: "RSA",
    use: "sig",
    alg: "RS256",
    kid,
    n: raw.n,
    e: raw.e,
  };
}

/** Assemble a public RS256 JWKS document for Crossmint external JWT configuration. */
export function exportRs256Jwks(keys: ReadonlyArray<Rs256PublicJwk>): Rs256Jwks {
  return { keys: [...keys] };
}

async function resolveSigningKey(key: CryptoKey | JsonWebKey): Promise<CryptoKey> {
  if (key instanceof CryptoKey) return key;
  return crypto.subtle.importKey("jwk", key, RSA_IMPORT_ALGO, false, ["sign"]);
}

async function resolveVerifyKey(
  publicKey: CryptoKey | JsonWebKey | undefined,
  privateKey: CryptoKey | JsonWebKey,
): Promise<{ readonly key: CryptoKey; readonly jwk: JsonWebKey }> {
  if (publicKey instanceof CryptoKey) {
    const jwk = await crypto.subtle.exportKey("jwk", publicKey);
    return { key: publicKey, jwk };
  }
  const sourceJwk = publicKey ?? (privateKey instanceof CryptoKey ? await crypto.subtle.exportKey("jwk", privateKey) : privateKey);
  if (sourceJwk.kty !== "RSA" || typeof sourceJwk.n !== "string" || typeof sourceJwk.e !== "string") {
    throw new TypeError("createRs256JwtAuthProvider: unable to derive public RSA JWK");
  }
  const pubOnly: JsonWebKey = { kty: "RSA", n: sourceJwk.n, e: sourceJwk.e, alg: "RS256", ext: true };
  const imported = await crypto.subtle.importKey("jwk", pubOnly, RSA_IMPORT_ALGO, true, ["verify"]);
  return { key: imported, jwk: pubOnly };
}

function encodeJsonPart(value: Record<string, unknown>): string {
  return base64UrlEncode(utf8Encode(JSON.stringify(value)));
}

/**
 * Create a lazy pure-WebCrypto RS256 custom-JWT auth provider for Crossmint.
 * Performs zero I/O or key imports on construction.
 */
export function createRs256JwtAuthProvider(options: Rs256JwtAuthProviderOptions): Rs256JwtAuthProvider {
  if (typeof options.issuer !== "string" || options.issuer.trim().length === 0) {
    throw new TypeError("createRs256JwtAuthProvider: issuer must be non-empty");
  }
  if (typeof options.kid !== "string" || options.kid.trim().length === 0) {
    throw new TypeError("createRs256JwtAuthProvider: kid must be non-empty");
  }
  if (typeof options.subject !== "string" || options.subject.trim().length === 0) {
    throw new TypeError("createRs256JwtAuthProvider: subject must be non-empty");
  }
  const ttlSeconds = options.ttlSeconds ?? 3600;
  if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds < 60 || ttlSeconds > 86_400) {
    throw new TypeError("createRs256JwtAuthProvider: ttlSeconds must be an integer between 60 and 86400");
  }

  let signingKeyPromise: Promise<CryptoKey> | null = null;
  let verifyBundlePromise: Promise<{ readonly key: CryptoKey; readonly jwk: JsonWebKey }> | null = null;

  const getSigningKey = () => (signingKeyPromise ??= resolveSigningKey(options.privateKey));
  const getVerifyBundle = () => (verifyBundlePromise ??= resolveVerifyKey(options.publicKey, options.privateKey));
  const nowFn = options.now ?? (() => Math.floor(Date.now() / 1000));

  return {
    issuer: options.issuer,
    kid: options.kid,
    getUserJwt: async (ctx) => {
      const iat = nowFn();
      const header = encodeJsonPart({ alg: "RS256", typ: "JWT", kid: options.kid });
      const claims: Record<string, unknown> = {
        iss: options.issuer,
        sub: ctx?.subject ?? options.subject,
        ...(ctx?.email ?? options.email ? { email: ctx?.email ?? options.email } : {}),
        iat,
        exp: iat + ttlSeconds,
        ...(ctx?.extraClaims ?? {}),
      };
      const payload = encodeJsonPart(claims);
      const signingInput = `${header}.${payload}`;
      const sigBuffer = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", await getSigningKey(), utf8Encode(signingInput));
      return `${signingInput}.${base64UrlEncode(new Uint8Array(sigBuffer))}`;
    },
    jwks: async () => {
      const { jwk } = await getVerifyBundle();
      return exportRs256Jwks([await exportRs256PublicJwk(jwk, options.kid)]);
    },
    verifyUserJwt: async (jwt, expectedSubject) => {
      const parts = jwt.split(".");
      if (parts.length !== 3) return null;
      const [hPart, pPart, sPart] = parts as [string, string, string];
      const headerBytes = base64UrlDecode(hPart);
      const payloadBytes = base64UrlDecode(pPart);
      const sigBytes = base64UrlDecode(sPart);
      if (headerBytes === null || payloadBytes === null || sigBytes === null) return null;
      let header: unknown;
      let payload: unknown;
      const headerText = utf8Decode(headerBytes);
      const payloadText = utf8Decode(payloadBytes);
      if (headerText === null || payloadText === null) return null;
      try {
        header = JSON.parse(headerText);
        payload = JSON.parse(payloadText);
      } catch {
        return null;
      }
      if (typeof header !== "object" || header === null || typeof payload !== "object" || payload === null) return null;
      const h = header as Record<string, unknown>;
      const p = payload as Record<string, unknown>;
      if (h.alg !== "RS256" || h.kid !== options.kid) return null;
      const { key } = await getVerifyBundle();
      const verified = await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5",
        key,
        sigBytes,
        utf8Encode(`${hPart}.${pPart}`),
      );
      if (!verified) return null;
      const now = nowFn();
      if (p.iss !== options.issuer || typeof p.exp !== "number" || now >= p.exp) return null;
      if (expectedSubject !== undefined && p.sub !== expectedSubject) return null;
      return p;
    },
  };
}
