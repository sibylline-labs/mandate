/**
 * Hand-built credentials. The library's own signers refuse to produce malformed input, so these
 * helpers sign whatever header, payload, and authenticator bytes a campaign asks for.
 */

import {
  base64UrlEncode,
  canonicalJson,
  exportPublicJwk,
  generateP256KeyPair,
  p1363ToDer,
  rootRequestDigest,
  sha256,
  sha256Base64Url,
  sha256Hex,
  utf8Encode,
  type MandateOfflineProof,
  type MandateRootRequest,
  type P256PublicJwk,
} from "../../../packages/core/dist/index.js";

export const NOW = 1_790_000_000;
export const RP_ID = "fuzz.example";
export const ORIGIN = "https://fuzz.example";

export interface Key {
  readonly privateKey: CryptoKey;
  readonly jwk: P256PublicJwk;
}

export async function newKey(): Promise<Key> {
  const pair = await generateP256KeyPair();
  return { privateKey: pair.privateKey, jwk: await exportPublicJwk(pair.publicKey) };
}

export const newKeys = (n: number): Promise<Array<Key>> => Promise.all(Array.from({ length: n }, newKey));

export async function signRaw(key: Key, data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const copy = new Uint8Array(new ArrayBuffer(data.length));
  copy.set(data);
  return new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, copy));
}

export const segment = (value: unknown): string =>
  base64UrlEncode(typeof value === "string" ? utf8Encode(value) : value instanceof Uint8Array ? value : utf8Encode(canonicalJson(value)));

/** Sign any header and payload. A string is used byte for byte, so duplicate keys survive. */
export async function forgeJws(key: Key, header: unknown, payload: unknown): Promise<string> {
  const input = `${segment(header)}.${segment(payload)}`;
  return `${input}.${base64UrlEncode(await signRaw(key, utf8Encode(input)))}`;
}

export interface AssertionParts {
  readonly authData: Uint8Array;
  readonly clientData: Uint8Array | string;
}

export async function authDataFor(rpId: string, flags: number, signCount = 1, tail: Uint8Array = new Uint8Array()): Promise<Uint8Array<ArrayBuffer>> {
  const out = new Uint8Array(new ArrayBuffer(37 + tail.length));
  out.set(await sha256(rpId), 0);
  out[32] = flags;
  new DataView(out.buffer).setUint32(33, signCount, false);
  out.set(tail, 37);
  return out;
}

export const clientDataFor = (challenge: string, origin = ORIGIN, type = "webauthn.get"): string => JSON.stringify({ type, challenge, origin });

/** Sign authenticator data and client data as an authenticator would, whatever they contain. */
export async function forgeAssertion(
  key: Key,
  { authData, clientData }: AssertionParts,
): Promise<{ readonly authenticatorData: string; readonly clientDataJSON: string; readonly signature: string }> {
  const client = typeof clientData === "string" ? utf8Encode(clientData) : clientData;
  const hash = await sha256(client);
  const signed = new Uint8Array(authData.length + hash.length);
  signed.set(authData, 0);
  signed.set(hash, authData.length);
  return {
    authenticatorData: base64UrlEncode(authData),
    clientDataJSON: base64UrlEncode(client),
    signature: base64UrlEncode(await derSignature(key, signed)),
  };
}

/** A DER signature that is not 64 bytes long, so it cannot be read as a raw `r || s` pair. */
async function derSignature(key: Key, data: Uint8Array): Promise<Uint8Array> {
  for (;;) {
    const der = p1363ToDer(await signRaw(key, data))!;
    if (der.length !== 64) return der;
  }
}

export function rootRequest(over: Partial<MandateRootRequest> & Pick<MandateRootRequest, "scopes">): MandateRootRequest {
  return {
    request_id: "req-fuzz",
    iat: NOW - 60,
    exp: NOW + 3600,
    max_depth: 0,
    max_uses: 1000,
    principal: { _tag: "member", member_id: "mem_fuzz" },
    ...over,
  };
}

/** A root proof over `request`, which need not be valid. */
export async function forgeRoot(holder: Key, request: unknown, parts: Partial<{ flags: number; origin: string; rpId: string }> = {}): Promise<MandateOfflineProof> {
  const challenge = await rootRequestDigest(request as MandateRootRequest);
  const assertion = await forgeAssertion(holder, {
    authData: await authDataFor(parts.rpId ?? RP_ID, parts.flags ?? 0x05),
    clientData: clientDataFor(challenge, parts.origin ?? ORIGIN),
  });
  return {
    version: "mandate-proof@1",
    root: {
      request: request as MandateRootRequest,
      public_key_jwk: holder.jwk,
      webauthn: { rpId: RP_ID, credentialId: "Y3JlZA", ...assertion },
    },
    links: [],
  };
}

/** An object nested `levels` deep, counting itself. */
export function nested(levels: number): Record<string, unknown> {
  let value: Record<string, unknown> = {};
  for (let i = 1; i < levels; i += 1) value = { a: value };
  return value;
}

/** Sign a `mandate-offline-proof@1` root over `payload`, whatever the authenticator saw. */
export async function forgeLegacyRoot(holder: Key, payload: unknown, parts: Partial<{ flags: number; origin: string }> = {}) {
  const text = canonicalJson(payload);
  const assertion = await forgeAssertion(holder, { authData: await authDataFor(RP_ID, parts.flags ?? 5), clientData: clientDataFor(await sha256Base64Url(text), parts.origin) });
  return { payload, statement_sha256: await sha256Hex(text), public_key_jwk: holder.jwk, webauthn: { credentialId: "Yw", rpId: RP_ID, ...assertion } };
}

export const LINK_HEADER = { alg: "ES256", typ: "mandate-link+jws" } as const;

/** Append a link signed by `signer`. `payload` need not narrow anything. */
export async function forgeLink(
  proof: MandateOfflineProof,
  parentPayload: unknown,
  signer: Key,
  payload: Record<string, unknown>,
  header: unknown = LINK_HEADER,
): Promise<{ readonly proof: MandateOfflineProof; readonly payload: Record<string, unknown> }> {
  const full = { parent_digest: await sha256Base64Url(canonicalJson(parentPayload)), ...payload };
  return { proof: { ...proof, links: [...proof.links, await forgeJws(signer, header, full)] }, payload: full };
}
