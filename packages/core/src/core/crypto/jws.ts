/**
 * Zero-dependency RFC 7515 compact ES256 JWS signing and verification over canonical JSON.
 */

import { base64UrlDecode, base64UrlEncode, canonicalJson, utf8Decode, utf8Encode } from "../encoding/index.js";
import { importP256VerifyKey } from "./jwk.js";

export const DEFAULT_MAX_JWS_LENGTH = 8192;

export interface CompactJwsHeader {
  readonly alg: string;
  readonly typ?: string;
  readonly kid?: string;
  readonly [key: string]: unknown;
}

export interface ParsedCompactJws {
  readonly headerSegment: string;
  readonly payloadSegment: string;
  readonly signatureSegment: string;
  readonly header: CompactJwsHeader;
  readonly payload: Record<string, unknown>;
  readonly signature: Uint8Array<ArrayBuffer>;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** Parse a compact 3-part JWS without verifying its signature, or `null` when malformed. */
export function parseCompactJws(raw: unknown, maxLength = DEFAULT_MAX_JWS_LENGTH): ParsedCompactJws | null {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > maxLength) return null;
  const parts = raw.split(".");
  if (parts.length !== 3) return null;
  const [headerSegment, payloadSegment, signatureSegment] = parts as [string, string, string];
  if (!headerSegment || !payloadSegment || !signatureSegment) return null;

  const headerBytes = base64UrlDecode(headerSegment);
  const payloadBytes = base64UrlDecode(payloadSegment);
  const signature = base64UrlDecode(signatureSegment);
  if (headerBytes === null || payloadBytes === null || signature === null) return null;

  const headerText = utf8Decode(headerBytes);
  const payloadText = utf8Decode(payloadBytes);
  if (headerText === null || payloadText === null) return null;

  let header: unknown;
  let payload: unknown;
  try {
    header = JSON.parse(headerText);
    payload = JSON.parse(payloadText);
  } catch {
    return null;
  }
  if (!isRecord(header) || !isRecord(payload) || typeof header.alg !== "string") return null;
  // RFC 7515 4.1.11: refuse critical extensions the verifier does not implement, and it implements none.
  if (header.crit !== undefined) return null;
  if (header.typ !== undefined && typeof header.typ !== "string") return null;
  if (header.kid !== undefined && typeof header.kid !== "string") return null;

  return {
    headerSegment,
    payloadSegment,
    signatureSegment,
    header: header as CompactJwsHeader,
    payload,
    signature,
  };
}

/** Sign `payload` (serialized with `canonicalJson`) into a compact ES256 JWS. */
export async function signCompactEs256Jws(
  payload: Readonly<Record<string, unknown>>,
  privateKey: CryptoKey,
  headerOptions?: { readonly typ?: string; readonly kid?: string },
): Promise<string> {
  const header: Record<string, string> = {
    alg: "ES256",
    ...(headerOptions?.typ !== undefined ? { typ: headerOptions.typ } : {}),
    ...(headerOptions?.kid !== undefined ? { kid: headerOptions.kid } : {}),
  };
  const headerSegment = base64UrlEncode(utf8Encode(canonicalJson(header)));
  const payloadSegment = base64UrlEncode(utf8Encode(canonicalJson(payload)));
  const signingInput = utf8Encode(`${headerSegment}.${payloadSegment}`);
  const sigBuffer = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, signingInput);
  return `${headerSegment}.${payloadSegment}.${base64UrlEncode(new Uint8Array(sigBuffer))}`;
}

export type VerifyJwsResult =
  | { readonly ok: true; readonly header: CompactJwsHeader; readonly payload: Record<string, unknown> }
  | { readonly ok: false; readonly code: "bad_jws" | "unsupported_alg" | "invalid_public_key" | "invalid_signature"; readonly detail: string };

/**
 * Verify a compact ES256 JWS against an untrusted P-256 public JWK (or imported CryptoKey).
 */
export async function verifyCompactEs256Jws(
  rawJws: unknown,
  publicKeyOrJwk: CryptoKey | unknown,
  options?: { readonly expectedTyp?: string; readonly maxLength?: number },
): Promise<VerifyJwsResult> {
  const parsed = parseCompactJws(rawJws, options?.maxLength ?? DEFAULT_MAX_JWS_LENGTH);
  if (parsed === null) {
    return { ok: false, code: "bad_jws", detail: "Malformed compact JWS" };
  }
  if (parsed.header.alg !== "ES256") {
    return { ok: false, code: "unsupported_alg", detail: `Expected alg=ES256, got ${JSON.stringify(parsed.header.alg)}` };
  }
  if (options?.expectedTyp !== undefined && parsed.header.typ !== options.expectedTyp) {
    return { ok: false, code: "unsupported_alg", detail: `Expected typ=${options.expectedTyp}, got ${JSON.stringify(parsed.header.typ)}` };
  }
  if (parsed.signature.length !== 64) {
    return { ok: false, code: "invalid_signature", detail: `ES256 JWS signature must be 64 bytes, got ${parsed.signature.length}` };
  }

  const key =
    typeof CryptoKey !== "undefined" && publicKeyOrJwk instanceof CryptoKey
      ? publicKeyOrJwk
      : await importP256VerifyKey(publicKeyOrJwk);
  if (key === null) {
    return { ok: false, code: "invalid_public_key", detail: "Invalid P-256 public key" };
  }

  const signingInput = utf8Encode(`${parsed.headerSegment}.${parsed.payloadSegment}`);
  try {
    const valid = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, parsed.signature, signingInput);
    if (!valid) {
      return { ok: false, code: "invalid_signature", detail: "ES256 JWS signature verification failed" };
    }
  } catch {
    return { ok: false, code: "invalid_signature", detail: "ES256 JWS signature verification error" };
  }

  return { ok: true, header: parsed.header, payload: parsed.payload };
}
