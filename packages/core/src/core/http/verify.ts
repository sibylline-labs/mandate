/**
 * Pure WebCrypto HTTP Request Proof-of-Possession verifier (`verifyHttpRequest`).
 *
 * Verifies in one fail-closed pipeline:
 *  1. Incoming HTTP request parsing (`method`, `origin`, `path`, `query`)
 *  2. Full Tier 1 `mandate-proof@1` WebAuthn ES256 root (`UP=1, UV=1`) + attenuation chain
 *  3. Leaf `cnf.jwk` presence + compact ES256 `mandate-pop+jws` signature verification
 *  4. Exact `chain_digest`, `method`, `origin`, `path`, `query`, and `body_sha256` binding
 *  5. Freshness window (`maxPopAgeSeconds` default 60s, `maxClockSkewSeconds` default 30s)
 *  6. Scope coverage via `defaultHttpScopeMapper` or custom `scopeMapper`
 *  7. Post-verification `ReplayStore.consume(jti, expiresAt)` check
 */

import { isMandateDigest, isNumericDate } from "../claims/index.js";
import { closedKeys, hasOnlyKeys, PROOF_JWS_HEADER_KEYS } from "../claims/closed.js";
import { sha256Base64Url, verifyCompactEs256Jws } from "../crypto/index.js";
import { holdsMandateBearer, type VerifyHttpErrorCode } from "../errors/index.js";
import { verifyOfflineProof, type VerifyCheck } from "../offline/index.js";
import {
  canonicalScope,
  coveringScope,
  MANDATE_REGISTRY,
  type MandateNarrowsCtx,
} from "../scope/index.js";
import {
  decodeProofHeader,
  defaultHttpScopeMapper,
  normalizeHttpRequest,
  readHttpBodyBytes,
  readHttpHeader,
} from "./sign.js";
import {
  DEFAULT_MAX_CLOCK_SKEW_SECONDS,
  DEFAULT_MAX_POP_AGE_SECONDS,
  DEFAULT_MAX_POP_HEADER_BYTES,
  DEFAULT_MAX_PROOF_HEADER_BYTES,
  MANDATE_POP_HEADER,
  MANDATE_POP_JWS_TYP,
  MANDATE_POP_VERSION,
  MANDATE_PROOF_HEADER,
  type HttpRequestLike,
  type MandateHttpPopPayload,
  type VerifyHttpRequestOptions,
  type VerifyHttpRequestResult,
} from "./types.js";

const METHOD_RE = /^[A-Z]{2,16}$/;
const JTI_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const ALLOWED_POP_KEYS = closedKeys<MandateHttpPopPayload>({
  v: true,
  method: true,
  origin: true,
  path: true,
  query: true,
  body_sha256: true,
  iat: true,
  jti: true,
  chain_digest: true,
});

function parsePopPayload(raw: Record<string, unknown>): MandateHttpPopPayload | null {
  if (!hasOnlyKeys(raw, ALLOWED_POP_KEYS)) return null;
  if (raw.v !== MANDATE_POP_VERSION) return null;
  if (typeof raw.method !== "string" || !METHOD_RE.test(raw.method)) return null;
  if (typeof raw.origin !== "string" || raw.origin.length === 0 || raw.origin.length > 512) return null;
  if (typeof raw.path !== "string" || !raw.path.startsWith("/") || raw.path.length > 2048) return null;
  if (typeof raw.query !== "string" || raw.query.length > 4096) return null;
  if (raw.body_sha256 !== undefined && !isMandateDigest(raw.body_sha256)) return null;
  if (!isNumericDate(raw.iat)) return null;
  if (typeof raw.jti !== "string" || !JTI_RE.test(raw.jti) || holdsMandateBearer(raw.jti)) return null;
  if (!isMandateDigest(raw.chain_digest)) return null;
  return raw as unknown as MandateHttpPopPayload;
}

function resolveProofInput(
  request: Request | HttpRequestLike,
  options: VerifyHttpRequestOptions,
): { readonly present: boolean; readonly value: unknown } {
  if (options.proof !== undefined) {
    if (typeof options.proof === "string") {
      return {
        present: options.proof.trim().length > 0,
        value: decodeProofHeader(options.proof, options.maxProofHeaderBytes ?? DEFAULT_MAX_PROOF_HEADER_BYTES),
      };
    }
    return { present: true, value: options.proof };
  }
  const rawHeader = readHttpHeader(request.headers, MANDATE_PROOF_HEADER);
  if (rawHeader === undefined || rawHeader.trim().length === 0) {
    return { present: false, value: null };
  }
  return {
    present: true,
    value: decodeProofHeader(rawHeader, options.maxProofHeaderBytes ?? DEFAULT_MAX_PROOF_HEADER_BYTES),
  };
}

/** Verify a Mandate-authenticated HTTP request (`X-Mandate-Proof` + `X-Mandate-Pop`). */
export async function verifyHttpRequest(
  request: Request | HttpRequestLike,
  options: VerifyHttpRequestOptions = {},
): Promise<VerifyHttpRequestResult> {
  const checks: Array<VerifyCheck> = [];
  const fail = (name: string, code: VerifyHttpErrorCode, detail: string): VerifyHttpRequestResult => {
    checks.push({ name, ok: false, detail });
    return { ok: false, code, detail, checks };
  };
  const pass = (name: string, detail: string): void => {
    checks.push({ name, ok: true, detail });
  };

  // 1. Parse and normalize incoming HTTP request
  const norm = normalizeHttpRequest(request);
  if (norm === null) {
    return fail("http.request", "invalid_http_request", "Malformed HTTP request method or URL");
  }
  pass("http.request", `${norm.method} ${norm.origin}${norm.path}`);

  // 2. Extract X-Mandate-Proof and X-Mandate-Pop headers
  const proofInput = resolveProofInput(request, options);
  if (!proofInput.present) {
    return fail("http.proof_header", "missing_proof", `Missing ${MANDATE_PROOF_HEADER} header`);
  }
  if (proofInput.value === null) {
    return fail("http.proof_header", "invalid_format", `Malformed or oversized ${MANDATE_PROOF_HEADER} header`);
  }

  const maxPopBytes = options.maxPopHeaderBytes ?? DEFAULT_MAX_POP_HEADER_BYTES;
  const rawPop = options.pop ?? readHttpHeader(request.headers, MANDATE_POP_HEADER);
  if (typeof rawPop !== "string" || rawPop.trim().length === 0) {
    return fail("http.pop_header", "missing_pop", `Missing ${MANDATE_POP_HEADER} header`);
  }
  if (rawPop.length > maxPopBytes) {
    return fail("http.pop_header", "invalid_pop", `${MANDATE_POP_HEADER} exceeds ${maxPopBytes} bytes`);
  }
  pass("http.headers", `${MANDATE_PROOF_HEADER} + ${MANDATE_POP_HEADER} present`);

  // 3. Verify full Tier 1 offline WebAuthn root + attenuation chain
  const now = options.now ?? Math.floor(Date.now() / 1000);
  const narrowsCtx: MandateNarrowsCtx = {
    registry: options.registry ?? MANDATE_REGISTRY,
    refContains: options.refContains ?? options.workRefContains,
  };
  const verified = await verifyOfflineProof(proofInput.value, {
    ...narrowsCtx,
    now,
    ...(options.expectedRpId !== undefined ? { expectedRpId: options.expectedRpId } : {}),
    ...(options.expectedWebAuthnOrigin !== undefined ? { expectedOrigin: options.expectedWebAuthnOrigin } : {}),
    ...(options.allowRawP1363 !== undefined ? { allowRawP1363: options.allowRawP1363 } : {}),
    ...(options.enrolledRootKeys !== undefined ? { enrolledRootKeys: options.enrolledRootKeys } : {}),
    ...(options.allowUnenrolledRoot !== undefined ? { allowUnenrolledRoot: options.allowUnenrolledRoot } : {}),
  });
  checks.push(...verified.checks);
  if (!verified.ok) {
    return { ok: false, code: verified.code, detail: verified.detail, checks };
  }

  // 4. Require leaf cnf.jwk and verify ES256 PoP JWS signature
  if (verified.leaf.cnf === undefined) {
    return fail("pop.cnf", "missing_cnf_jwk", "Leaf mandate does not bind a cnf.jwk key for HTTP PoP");
  }
  const jwsResult = await verifyCompactEs256Jws(rawPop.trim(), verified.leaf.cnf.jwk, {
    expectedTyp: MANDATE_POP_JWS_TYP,
    maxLength: maxPopBytes,
  });
  if (!jwsResult.ok) {
    const code: VerifyHttpErrorCode =
      jwsResult.code === "invalid_signature"
        ? "pop_invalid_signature"
        : jwsResult.code === "invalid_public_key"
          ? "invalid_public_key"
          : "invalid_pop";
    return fail("pop.signature", code, jwsResult.detail);
  }
  const pop = hasOnlyKeys(jwsResult.header, PROOF_JWS_HEADER_KEYS) ? parsePopPayload(jwsResult.payload) : null;
  if (pop === null) {
    return fail("pop.payload", "invalid_pop", "Malformed mandate-pop+jws payload claims");
  }
  pass("pop.signature", "ES256 PoP verified against leaf cnf.jwk");

  // 5. Verify chain digest and exact HTTP request binding
  if (pop.chain_digest !== verified.chainDigest) {
    return fail("pop.chain_digest", "pop_chain_mismatch", "PoP chain_digest does not match X-Mandate-Proof chainDigest");
  }
  pass("pop.chain_digest", `bound to ${verified.chainDigest.slice(0, 16)}...`);

  if (options.expectedRequestOrigin !== undefined && norm.origin !== options.expectedRequestOrigin) {
    return fail("pop.request", "pop_request_mismatch", `Request origin ${norm.origin} does not match expectedRequestOrigin`);
  }
  if (pop.method !== norm.method || pop.origin !== norm.origin || pop.path !== norm.path || pop.query !== norm.query) {
    return fail("pop.request", "pop_request_mismatch", "PoP method/origin/path/query does not match HTTP request");
  }
  pass("pop.request", `${pop.method} ${pop.origin}${pop.path}${pop.query ? `?${pop.query}` : ""}`);

  // 6. Verify body SHA-256 binding
  const bodyBytes = await readHttpBodyBytes(request, options.body);
  if (pop.body_sha256 !== undefined) {
    const actualHash = await sha256Base64Url(bodyBytes ?? new Uint8Array(0));
    if (actualHash !== pop.body_sha256) {
      return fail("pop.body", "pop_body_mismatch", "Request body SHA-256 does not match signed body_sha256");
    }
    pass("pop.body", `body_sha256 verified (${bodyBytes?.byteLength ?? 0} bytes)`);
  } else if ((bodyBytes !== undefined && bodyBytes.byteLength > 0) || options.requireBodyHash === true) {
    return fail("pop.body", "pop_body_mismatch", "Request body present (or requireBodyHash enabled) without signed body_sha256");
  }

  // 7. Verify PoP freshness window
  const maxAge = options.maxPopAgeSeconds ?? DEFAULT_MAX_POP_AGE_SECONDS;
  const maxSkew = options.maxClockSkewSeconds ?? DEFAULT_MAX_CLOCK_SKEW_SECONDS;
  if (!Number.isFinite(now) || !Number.isFinite(maxAge) || maxAge <= 0 || !Number.isFinite(maxSkew) || maxSkew < 0) {
    return fail("pop.freshness", "pop_expired", "Invalid freshness clock or window bounds");
  }
  if (now - pop.iat > maxAge) {
    return fail("pop.freshness", "pop_expired", `PoP age ${now - pop.iat}s exceeds maxPopAgeSeconds (${maxAge}s)`);
  }
  if (pop.iat - now > maxSkew) {
    return fail("pop.freshness", "pop_expired", `PoP iat is ${pop.iat - now}s ahead of clock (maxClockSkewSeconds=${maxSkew}s)`);
  }
  pass("pop.freshness", `age=${now - pop.iat}s within [-${maxSkew}s, +${maxAge}s]`);

  // 8. Derive required scope and check leaf mandate coverage
  let requiredScope: string | null = null;
  if (options.scopeMapper !== undefined) {
    let mapped: string | null;
    try {
      mapped = options.scopeMapper(norm);
    } catch {
      return fail("http.scope", "scope_mapping_failed", "Custom scopeMapper threw while mapping HTTP request");
    }
    if (mapped !== null) {
      if (typeof mapped !== "string" || holdsMandateBearer(mapped) || canonicalScope(mapped) !== mapped) {
        return fail("http.scope", "scope_mapping_failed", "Custom scopeMapper returned an invalid or non-canonical scope");
      }
      requiredScope = mapped;
    }
  } else {
    requiredScope = defaultHttpScopeMapper(norm);
    if (requiredScope === null) {
      return fail("http.scope", "not_covered", "HTTP request could not be mapped to a canonical mandate:http:request scope");
    }
  }

  let coveredBy: string | null = null;
  if (requiredScope !== null) {
    coveredBy = coveringScope(verified.leaf.scopes, requiredScope, narrowsCtx);
    if (coveredBy === null) {
      return fail("http.scope", "not_covered", `Leaf mandate scopes do not cover ${requiredScope}`);
    }
    pass("http.scope", `covered by ${coveredBy}`);
  }

  // 9. Replay protection (runs strictly after crypto, freshness, and scope checks pass)
  if (options.replayStore !== undefined) {
    // A PoP is still fresh at `iat + maxAge`, and stores drop entries once `expiresAt <= now`.
    const replayExpiresAt = pop.iat + maxAge + maxSkew + 1;
    const accepted = await options.replayStore.consume(pop.jti, replayExpiresAt, now);
    if (!accepted) {
      return fail("pop.replay", "pop_replayed", "PoP jti nonce was already consumed, or the replay store is full");
    }
    pass("pop.replay", `jti=${pop.jti} recorded until ${replayExpiresAt}`);
  }

  return {
    ok: true,
    checks,
    rootDigest: verified.rootDigest,
    chainDigest: verified.chainDigest,
    depth: verified.depth,
    root: verified.root,
    links: verified.links,
    leaf: verified.leaf,
    coveredBy,
    requiredScope,
    pop,
    request: norm,
  };
}
