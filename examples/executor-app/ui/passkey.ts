/**
 * Browser WebAuthn passkey ceremony & ephemeral `cnf.jwk` attenuation helpers.
 *
 * All key material and signed proofs live strictly in ephemeral in-memory state;
 * nothing is persisted to localStorage or sessionStorage.
 */

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(input: string): Uint8Array<ArrayBuffer> {
  const pad = input.length % 4 === 0 ? "" : "=".repeat(4 - (input.length % 4));
  const raw = atob(input.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(new ArrayBuffer(raw.length));
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

/** Deterministic canonical JSON matching Mandate Spec v1 (sorted object keys, compact). */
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

export interface BrowserRootRequest {
  readonly request_id: string;
  readonly principal: { readonly _tag: "member"; readonly member_id: string };
  readonly iat: number;
  readonly exp: number;
  readonly max_depth: number;
  readonly max_uses: number;
  readonly scopes: ReadonlyArray<string>;
  readonly cnf?: { readonly jwk: JsonWebKey };
}

export interface EphemeralHolderKey {
  readonly privateKey: CryptoKey;
  readonly publicJwk: { readonly kty: "EC"; readonly crv: "P-256"; readonly x: string; readonly y: string };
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

/**
 * Trigger a browser WebAuthn passkey assertion (`userVerification: "required"`)
 * over the exact SHA-256 digest of the canonical Mandate root request.
 */
export async function signWithBrowserPasskey(
  request: BrowserRootRequest,
  rpId: string,
  publicKeyJwk: { readonly kty: "EC"; readonly crv: "P-256"; readonly x: string; readonly y: string },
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
      public_key_jwk: publicKeyJwk,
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

/** Sign an attenuated child delegation hop in-memory using the ephemeral holder key. */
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
  const parentCanonical = parsed.links.length === 0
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
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, holderKey.privateKey, signingInput));
  const jws = `${headerB64}.${payloadB64}.${toBase64Url(sig)}`;
  return JSON.stringify({ ...parsed, links: [...parsed.links, jws] }, null, 2);
}
