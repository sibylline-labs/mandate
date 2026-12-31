/**
 * Zero-dependency Fetch / Cloudflare Worker edge verifier for Mandate-authenticated
 * AI Agent Browsers and API clients.
 *
 * Verifies in pure WebCrypto (< 1 ms steady-state, zero nodejs_compat):
 *  - WebAuthn ES256 passkey root (UP=1, UV=1, rpIdHash, canonical challenge digest)
 *    signed by one of `enrolledRootKeys`; with none configured, every request is refused
 *  - Monotonic narrows() attenuation chain (CORE_MANDATE_REGISTRY)
 *  - Per-request ES256 HTTP Proof-of-Possession (X-Mandate-Pop signed by leaf cnf.jwk)
 *  - Optional Agent Browser origin/op policy (mandate:browser:act)
 *  - Replay protection on PoP jti via pluggable ReplayStore
 */

import {
  CORE_MANDATE_REGISTRY,
  coveringScope,
  createMemoryReplayStore,
  verifyHttpRequest,
} from "@sibylline-labs/mandate";

const DEFAULT_ACCOUNTS = [
  { id: "acct_checking_01", currency: "USD", balance_cents: 428_500 },
  { id: "acct_treasury_02", currency: "USD", balance_cents: 1_950_000 },
];

const AUTH_FAILURE_CODES = new Set([
  "missing_proof",
  "missing_pop",
  "invalid_pop",
  "pop_invalid_signature",
  "pop_chain_mismatch",
  "pop_request_mismatch",
  "pop_body_mismatch",
  "pop_expired",
  "pop_replayed",
  "missing_cnf_jwk",
  "user_presence_required",
  "user_verification_required",
  "invalid_signature",
  "challenge_mismatch",
  "rp_id_mismatch",
  "origin_mismatch",
  "root_key_not_enrolled",
  "expired",
]);

function jsonResponse(body, status, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders,
    },
  });
}

/**
 * Create a Fetch handler enforcing Mandate HTTP PoP and optional Agent Browser scope checks.
 */
export function createEdgeAgentGuard(options = {}) {
  const replayStore = options.replayStore ?? createMemoryReplayStore();
  const registry = options.registry ?? CORE_MANDATE_REGISTRY;
  const expectedRpId = options.expectedRpId ?? "bank.example";
  const expectedWebAuthnOrigin = options.expectedWebAuthnOrigin;
  const expectedRequestOrigin = options.expectedRequestOrigin ?? "https://api.bank.example";
  const requiredBrowserOrigin = options.requiredBrowserOrigin ?? "app.bank.example";

  return async function fetch(request) {
    const t0 = performance.now();
    const verified = await verifyHttpRequest(request, {
      expectedRpId,
      ...(expectedWebAuthnOrigin ? { expectedWebAuthnOrigin } : {}),
      expectedRequestOrigin,
      enrolledRootKeys: options.enrolledRootKeys ?? [],
      registry,
      replayStore,
      ...(options.now ? { now: options.now() } : {}),
    });
    const verifyMs = performance.now() - t0;

    if (!verified.ok) {
      const status = AUTH_FAILURE_CODES.has(verified.code) ? 401 : 403;
      return jsonResponse(
        {
          error: "mandate_denied",
          code: verified.code,
          detail: verified.detail,
          verify_ms: Number(verifyMs.toFixed(3)),
        },
        status,
        { "x-mandate-verify-ms": verifyMs.toFixed(3) },
      );
    }

    // If the request identifies an Agent Browser session, also require matching mandate:browser:act
    const browserOrigin = request.headers.get("x-agent-browser-origin");
    let browserCoveredBy = null;
    if (browserOrigin !== null) {
      const browserOp = verified.request.method === "GET" || verified.request.method === "HEAD" ? "read" : "write";
      const requiredBrowserScope = `mandate:browser:act?ops=${browserOp}&origin=${requiredBrowserOrigin}`;
      browserCoveredBy =
        browserOrigin === requiredBrowserOrigin
          ? coveringScope(verified.leaf.scopes, requiredBrowserScope, { registry })
          : null;
      if (browserCoveredBy === null) {
        return jsonResponse(
          {
            error: "mandate_denied",
            code: "not_covered",
            detail: `Agent Browser scope ${requiredBrowserScope} is not covered by leaf mandate`,
            verify_ms: Number(verifyMs.toFixed(3)),
          },
          403,
          { "x-mandate-verify-ms": verifyMs.toFixed(3) },
        );
      }
    }

    const baseHeaders = {
      "x-mandate-verified": "1",
      "x-mandate-verify-ms": verifyMs.toFixed(3),
      "x-mandate-chain-digest": verified.chainDigest,
      "x-mandate-depth": String(verified.depth),
    };

    if (verified.request.method === "GET" && verified.request.path.startsWith("/v1/accounts")) {
      return jsonResponse(
        {
          ok: true,
          route: verified.request.path,
          accounts: DEFAULT_ACCOUNTS,
          mandate: {
            depth: verified.depth,
            chain_digest: verified.chainDigest,
            jti: verified.pop.jti,
            http_covered_by: verified.coveredBy,
            browser_covered_by: browserCoveredBy,
          },
          verify_ms: Number(verifyMs.toFixed(3)),
        },
        200,
        baseHeaders,
      );
    }

    if (verified.request.method === "POST" && verified.request.path === "/v1/transfers") {
      return jsonResponse(
        { ok: true, status: "queued", chain_digest: verified.chainDigest },
        202,
        baseHeaders,
      );
    }

    return jsonResponse({ error: "not_found", path: verified.request.path }, 404, baseHeaders);
  };
}

const defaultFetch = createEdgeAgentGuard();

/** Cloudflare Workers module-syntax entrypoint (`export default { fetch }`). */
export default {
  fetch: defaultFetch,
};
