/**
 * Standalone MCP JSON-RPC HTTP Gateway example (< 5 minutes, zero external accounts).
 *
 * Starts a local MCP HTTP server guarded by `@sibylline-labs/mandate-mcp`
 * and sends real `fetch()` JSON-RPC 2.0 requests exercising:
 *  1. Unauthenticated `tools/list` pass-through
 *  2. Unauthenticated `tools/call` -> structured `mandate_required` + `sign_url` (0 upstream calls)
 *  3. Tier 1 offline proof via `_meta.mandate` -> autonomous upstream execution
 *  4. Tier 1 offline proof via `X-Mandate-Proof` header -> allowed + header stripped before upstream
 *  5. Out-of-scope call ($500 > $100) -> `not_covered` + `sign_url` (upstream untouched)
 *  6. 1-byte tampered proof -> fail closed (`invalid_signature`, `sign_url: null`)
 *  7. Tier 2 online `X-Mandate` spend + JWKS verification + `max_uses: 1` exhaustion + redaction
 */

import assert from "node:assert/strict";
import { base64UrlDecode, base64UrlEncode, createMemoryAuthority, rootRequestDigest } from "@sibylline-labs/mandate";
import { createSoftAuthenticator } from "@sibylline-labs/mandate/testing";
import { MANDATE_HEADER, MANDATE_PROOF_HEADER } from "@sibylline-labs/mandate-mcp";
import { GATEWAY_REGISTRY, startMcpGateway } from "./server.mjs";

const now = () => Math.floor(Date.now() / 1000);
const RP_ID = "mcp-gateway.example";
const ORIGIN = `https://${RP_ID}`;
const SIGN_URL_BASE = "https://signer.example/mandates/sign";

function tamperLastByte(base64url) {
  const bytes = base64UrlDecode(base64url);
  assert.ok(bytes && bytes.length > 0, "expected canonical base64url signature");
  bytes[bytes.length - 1] ^= 0x01;
  return base64UrlEncode(bytes);
}

async function rpcCall(url, payload, extraHeaders = {}) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", ...extraHeaders },
    body: JSON.stringify({ jsonrpc: "2.0", ...payload }),
  });
  assert.equal(res.status, 200);
  return res.json();
}

function parseToolPayload(rpcResponse) {
  const text = rpcResponse.result?.content?.[0]?.text ?? "{}";
  return JSON.parse(text);
}

async function main() {
  console.log("=== Mandate MCP JSON-RPC Gateway Quickstart ===\n");

  const passkey = await createSoftAuthenticator({ rpId: RP_ID, origin: ORIGIN });
  const authority = createMemoryAuthority({
    registry: GATEWAY_REGISTRY,
    rpId: RP_ID,
    origin: ORIGIN,
    signUrlBase: SIGN_URL_BASE,
  });
  authority.registerPasskey(passkey.credentialId, passkey.publicKeyJwk);

  const gateway = await startMcpGateway({
    expectedRpId: RP_ID,
    expectedOrigin: ORIGIN,
    enrolledRootKeys: [passkey.publicKeyJwk],
    authority,
    signUrlBase: SIGN_URL_BASE,
  });

  try {
    console.log(`Gateway listening on ${gateway.url}\n`);

    // 1. tools/list passes through unauthenticated
    const listed = await rpcCall(gateway.url, { id: 1, method: "tools/list", params: {} });
    assert.equal(listed.result.tools.length, 2);
    console.log(`[1] tools/list -> ${listed.result.tools.map((t) => t.name).join(", ")}`);

    // 2. Unauthenticated tools/call -> mandate_required + sign_url; upstream NOT called
    const missing = await rpcCall(gateway.url, {
      id: 2,
      method: "tools/call",
      params: { name: "issue_refund", arguments: { amountCents: 1500, currency: "USD" } },
    });
    const missingBody = parseToolPayload(missing);
    assert.equal(missing.result.isError, true);
    assert.equal(missingBody.code, "missing_mandate");
    assert.ok(missingBody.sign_url?.startsWith(SIGN_URL_BASE));
    assert.equal(gateway.upstreamLog.length, 0);
    console.log(`[2] Unauthenticated issue_refund -> ${missingBody.code} (upstreamCalls=0, sign_url emitted)`);

    // Mint Tier 1 offline passkey proof ($100 USD cap)
    const issuedAt = now();
    const rootProof = await passkey.signRootProof({
      request_id: "req_mcp_root_01",
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000002" },
      scopes: ["mandate:refund:issue?amount_cents=10000&currencies=USD"],
      iat: issuedAt,
      exp: issuedAt + 3600,
      max_depth: 0,
      max_uses: 5,
    });

    // 3. Tier 1 proof inside `_meta.mandate`
    const viaMeta = await rpcCall(gateway.url, {
      id: 3,
      method: "tools/call",
      params: {
        name: "issue_refund",
        arguments: { amountCents: 1500, currency: "USD" },
        _meta: { mandate: rootProof },
      },
    });
    assert.equal(parseToolPayload(viaMeta).executed, true);
    assert.equal(gateway.upstreamLog.length, 1);
    console.log("[3] Tier 1 proof via _meta.mandate ($15 USD) -> allowed (upstreamCalls=1)");

    // 4. Tier 1 proof via `X-Mandate-Proof` HTTP header (stripped before upstream)
    const encodedProof = Buffer.from(JSON.stringify(rootProof), "utf8").toString("base64url");
    const viaHeader = await rpcCall(
      gateway.url,
      {
        id: 4,
        method: "tools/call",
        params: { name: "issue_refund", arguments: { amountCents: 2000, currency: "USD" } },
      },
      { [MANDATE_PROOF_HEADER]: encodedProof },
    );
    assert.equal(parseToolPayload(viaHeader).executed, true);
    assert.equal(gateway.upstreamLog.length, 2);
    const leakedHeaders = gateway.upstreamLog[1].headers.filter((h) => h.toLowerCase().startsWith("x-mandate"));
    assert.equal(leakedHeaders.length, 0);
    console.log("[4] Tier 1 proof via X-Mandate-Proof ($20 USD) -> allowed (0 x-mandate* headers forwarded upstream)");

    // 5. Out-of-scope ($500 > $100) -> not_covered + sign_url; upstream untouched
    const overCap = await rpcCall(gateway.url, {
      id: 5,
      method: "tools/call",
      params: {
        name: "issue_refund",
        arguments: { amountCents: 50_000, currency: "USD" },
        _meta: { mandate: rootProof },
      },
    });
    const overBody = parseToolPayload(overCap);
    assert.equal(overCap.result.isError, true);
    assert.equal(overBody.code, "not_covered");
    assert.ok(overBody.sign_url?.startsWith(SIGN_URL_BASE));
    assert.equal(gateway.upstreamLog.length, 2);
    console.log(`[5] Out-of-scope $500 USD -> ${overBody.code} (upstreamCalls=2, sign_url emitted)`);

    // 6. 1-byte tampered proof -> fail closed, sign_url: null
    const tampered = structuredClone(rootProof);
    tampered.root.webauthn.signature = tamperLastByte(tampered.root.webauthn.signature);
    const badSig = await rpcCall(gateway.url, {
      id: 6,
      method: "tools/call",
      params: {
        name: "issue_refund",
        arguments: { amountCents: 1500, currency: "USD" },
        _meta: { mandate: tampered },
      },
    });
    const badBody = parseToolPayload(badSig);
    assert.equal(badSig.result.isError, true);
    assert.equal(badBody.code, "invalid_signature");
    assert.equal(badBody.sign_url, null);
    assert.equal(gateway.upstreamLog.length, 2);
    console.log(`[6] 1-byte tampered proof -> ${badBody.code} (sign_url=null, upstreamCalls=2)`);

    // 7. Tier 2 online `X-Mandate` handle (max_uses: 1) + redaction + header stripping
    const onlineIat = now();
    const onlineReq = {
      request_id: "req_mcp_online_01",
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000002" },
      scopes: ["mandate:refund:issue?amount_cents=5000&currencies=USD"],
      iat: onlineIat,
      exp: onlineIat + 3600,
      max_depth: 0,
      max_uses: 1,
    };
    const minted = await authority.mintRoot({
      request: onlineReq,
      assertion: await passkey.signChallengeContract(await rootRequestDigest(onlineReq)),
    });
    assert.equal(minted._tag, "minted");

    const tier2Ok = await rpcCall(
      gateway.url,
      {
        id: 7,
        method: "tools/call",
        params: { name: "issue_refund", arguments: { amountCents: 2500, currency: "USD" } },
      },
      { [MANDATE_HEADER]: minted.handle },
    );
    assert.equal(parseToolPayload(tier2Ok).executed, true);
    assert.equal(gateway.upstreamLog.length, 3);
    assert.equal(
      gateway.upstreamLog[2].headers.filter((h) => h.toLowerCase().startsWith("x-mandate")).length,
      0,
    );
    console.log("[7a] Tier 2 X-Mandate spend ($25 USD, max_uses=1) -> allowed (X-Mandate stripped upstream)");

    const tier2Exhausted = await rpcCall(
      gateway.url,
      {
        id: 8,
        method: "tools/call",
        params: { name: "issue_refund", arguments: { amountCents: 1000, currency: "USD" } },
      },
      { [MANDATE_HEADER]: minted.handle },
    );
    const exhaustedBody = parseToolPayload(tier2Exhausted);
    assert.equal(tier2Exhausted.result.isError, true);
    assert.equal(exhaustedBody.code, "exhausted");
    assert.equal(JSON.stringify(tier2Exhausted).includes(minted.handle), false);
    console.log(`[7b] Second spend on max_uses=1 handle -> ${exhaustedBody.code} (bearer redacted)`);

    console.log("\nALL MCP GATEWAY CHECKS PASSED.");
  } finally {
    await gateway.close();
  }
}

await main();
