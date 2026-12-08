/**
 * Pure WebCrypto HTTP Request Proof-of-Possession signing (`signHttpRequest`)
 * and shared HTTP request normalization, header codecs, and default scope mapping.
 */

import { mandateChainDigest, rootRequestDigest } from "../claims/index.js";
import {
  importP256SignKey,
  parseCompactJws,
  sha256Base64Url,
  signCompactEs256Jws,
  type P256PrivateJwk,
} from "../crypto/index.js";
import {
  base64UrlDecode,
  base64UrlEncode,
  canonicalJson,
  generateUlid,
  utf8Decode,
  utf8Encode,
} from "../encoding/index.js";
import type { MandateOfflineProof } from "../offline/index.js";
import { canonicalScope } from "../scope/index.js";
import {
  MANDATE_POP_HEADER,
  MANDATE_POP_JWS_TYP,
  MANDATE_POP_VERSION,
  MANDATE_PROOF_HEADER,
  type HttpBodyInput,
  type HttpHeadersInput,
  type HttpRequestLike,
  type HttpScopeMapperContext,
  type MandateHttpPopPayload,
  type NormalizedHttpRequest,
  type SignedHttpRequest,
  type SignHttpRequestOptions,
} from "./types.js";

const METHOD_RE = /^[A-Za-z]{2,16}$/;

/** Parse and normalize an HTTP request's method, origin, host, path, and query. */
export function normalizeHttpRequest(input: Request | HttpRequestLike): NormalizedHttpRequest | null {
  if (typeof input !== "object" || input === null) return null;
  if (typeof input.method !== "string" || !METHOD_RE.test(input.method.trim())) return null;
  if (typeof input.url !== "string" || input.url.length === 0 || input.url.length > 8192) return null;

  let parsed: URL;
  try {
    parsed = new URL(input.url);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
  if (parsed.username !== "" || parsed.password !== "") return null;

  const query = parsed.search.startsWith("?") ? parsed.search.slice(1) : "";
  return {
    method: input.method.trim().toUpperCase(),
    origin: parsed.origin,
    host: parsed.host,
    path: parsed.pathname,
    query,
  };
}

/** Read a header case-insensitively from Fetch `Headers` or a plain record. */
export function readHttpHeader(headers: HttpHeadersInput | undefined, name: string): string | undefined {
  if (headers === undefined) return undefined;
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    return headers.get(name) ?? undefined;
  }
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers as Record<string, string | ReadonlyArray<string> | undefined>)) {
    if (k.toLowerCase() !== lower || v === undefined) continue;
    return typeof v === "string" ? v : v[0];
  }
  return undefined;
}

function toBodyBytes(body: HttpBodyInput): Uint8Array<ArrayBuffer> | undefined {
  if (body === undefined || body === null) return undefined;
  if (typeof body === "string") return utf8Encode(body);
  if (body instanceof ArrayBuffer) {
    const out = new Uint8Array(new ArrayBuffer(body.byteLength));
    out.set(new Uint8Array(body));
    return out;
  }
  const out = new Uint8Array(new ArrayBuffer(body.byteLength));
  out.set(body);
  return out;
}

function isFetchRequest(input: Request | HttpRequestLike): input is Request {
  return typeof Request !== "undefined" && input instanceof Request;
}

/** Extract raw body bytes without consuming a Fetch `Request` (uses `request.clone()`). */
export async function readHttpBodyBytes(
  input: Request | HttpRequestLike,
  bodyOverride?: HttpBodyInput,
): Promise<Uint8Array<ArrayBuffer> | undefined> {
  if (bodyOverride !== undefined) return toBodyBytes(bodyOverride);
  if (isFetchRequest(input)) {
    if (input.body === null) return undefined;
    const buf = await input.clone().arrayBuffer();
    return new Uint8Array(buf);
  }
  return toBodyBytes(input.body);
}

/**
 * Default HTTP request -> Mandate scope mapper:
 * `mandate:http:request?methods=<METHOD>&target=url:<host><path>`
 *
 * Strips trailing slashes on `<path>` so `url:` segment-prefix grammar holds
 * cleanly (`/` -> `url:<host>`, `/v1/orders/` -> `url:<host>/v1/orders`).
 */
export function defaultHttpScopeMapper(ctx: HttpScopeMapperContext): string | null {
  const normPath = ctx.path === "/" ? "" : ctx.path.replace(/\/+$/, "");
  return canonicalScope(`mandate:http:request?methods=${ctx.method}&target=url:${ctx.host}${normPath}`);
}

/** Encode a `mandate-proof@1` bundle as unpadded base64url canonical JSON for `X-Mandate-Proof`. */
export function encodeProofHeader(proof: MandateOfflineProof): string {
  return base64UrlEncode(utf8Encode(canonicalJson(proof)));
}

/** Decode an `X-Mandate-Proof` header (accepts base64url UTF-8 JSON or raw JSON object). */
export function decodeProofHeader(raw: string, maxBytes: number): unknown | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxBytes) return null;
  let jsonText: string;
  if (trimmed.startsWith("{")) {
    jsonText = trimmed;
  } else {
    const bytes = base64UrlDecode(trimmed);
    if (bytes === null || bytes.byteLength > maxBytes) return null;
    const decoded = utf8Decode(bytes);
    if (decoded === null || !decoded.trimStart().startsWith("{")) return null;
    jsonText = decoded;
  }
  try {
    return JSON.parse(jsonText) as unknown;
  } catch {
    return null;
  }
}

/** Compute the canonical `chainDigest` of a `mandate-proof@1` bundle. */
export async function computeProofChainDigest(proof: MandateOfflineProof): Promise<string> {
  const digests: Array<string> = [await rootRequestDigest(proof.root.request)];
  for (const rawLink of proof.links) {
    const parsed = parseCompactJws(rawLink);
    if (parsed === null) {
      throw new TypeError("signHttpRequest: proof contains a malformed delegation link JWS");
    }
    digests.push(await sha256Base64Url(canonicalJson(parsed.payload)));
  }
  return mandateChainDigest(digests);
}

/**
 * Sign an outgoing HTTP request with the leaf mandate's `cnf.jwk` private key,
 * returning compact `X-Mandate-Pop` (`typ: "mandate-pop+jws"`) and `X-Mandate-Proof` headers.
 */
export async function signHttpRequest(
  request: Request | HttpRequestLike,
  proof: MandateOfflineProof,
  leafPrivateKey: P256PrivateJwk | CryptoKey,
  options: SignHttpRequestOptions = {},
): Promise<SignedHttpRequest> {
  const normalized = normalizeHttpRequest(request);
  if (normalized === null) {
    throw new TypeError("signHttpRequest: invalid HTTP request method or URL");
  }

  let signKey: CryptoKey;
  if (typeof CryptoKey !== "undefined" && leafPrivateKey instanceof CryptoKey) {
    signKey = leafPrivateKey;
  } else {
    const imported = await importP256SignKey(leafPrivateKey);
    if (imported === null) {
      throw new TypeError("signHttpRequest: invalid P-256 leaf private JWK");
    }
    signKey = imported;
  }

  const bodyBytes = await readHttpBodyBytes(request, options.body);
  const bodySha256 =
    bodyBytes !== undefined && (bodyBytes.byteLength > 0 || options.includeEmptyBodyHash === true)
      ? await sha256Base64Url(bodyBytes)
      : undefined;

  const chainDigest = options.chainDigest ?? (await computeProofChainDigest(proof));
  const iat = options.iat ?? Math.floor(Date.now() / 1000);
  const jti = options.jti ?? generateUlid();

  const payload: MandateHttpPopPayload = {
    v: MANDATE_POP_VERSION,
    method: normalized.method,
    origin: normalized.origin,
    path: normalized.path,
    query: normalized.query,
    ...(bodySha256 !== undefined ? { body_sha256: bodySha256 } : {}),
    iat,
    jti,
    chain_digest: chainDigest,
  };

  const pop = await signCompactEs256Jws(payload as unknown as Record<string, unknown>, signKey, {
    typ: MANDATE_POP_JWS_TYP,
  });
  const proofHeader = options.encodeProofHeader === false ? canonicalJson(proof) : encodeProofHeader(proof);

  return {
    pop,
    proofHeader,
    headers: {
      [MANDATE_PROOF_HEADER]: proofHeader,
      [MANDATE_POP_HEADER]: pop,
    },
    payload,
    chainDigest,
  };
}
