import { beforeAll, describe, expect, test } from "bun:test";
import {
  attenuateOfflineProof,
  base64UrlEncode,
  exportPublicJwk,
  generateP256KeyPair,
  MANDATE_OFFLINE_PROOF_VERSION,
  MANDATE_REGISTRY,
  rootRequestDigest,
  utf8Encode,
  type MandateOfflineProof,
  type MandateRegistry,
  type MandateRootRequest,
} from "@sibylline-labs/mandate";
import { createMemoryAuthority, createSoftAuthenticator, type SoftAuthenticator } from "@sibylline-labs/mandate/testing";
import {
  createMcpMandateMiddleware,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type McpMandateRequiredPayload,
} from "@sibylline-labs/mandate-mcp";

const NOW = 1_800_000_000;
const RP_ID = "mcp.example.com";
const ORIGIN = "https://mcp.example.com";

const TEST_REGISTRY: MandateRegistry = {
  ...MANDATE_REGISTRY,
  "refund:issue": {
    params: {
      amount_cents: { type: "int", required: true, min: 0, max: 1_000_000 },
      currencies: { type: "set", required: true, values: ["EUR", "GBP", "USD"] },
    },
    role_eligible: false,
    enforcement_locus: "server",
    move_grace: null,
    internal: false,
    defaults: {},
    template: "Issue refund up to {amount_cents} cents in {currencies}",
  },
};

function refundScopeMapper(toolName: string, args: Record<string, unknown>): string | null {
  if (toolName === "health_check") return null;
  if (toolName !== "issue_refund") return null;
  const cents = Number(args.amountCents);
  const currency = String(args.currency ?? "USD");
  return `mandate:refund:issue?amount_cents=${cents}&currencies=${currency}`;
}

describe("@sibylline-labs/mandate-mcp", () => {
  let authenticator: SoftAuthenticator;
  let rootProof: MandateOfflineProof;
  let childProof: MandateOfflineProof;

  beforeAll(async () => {
    authenticator = await createSoftAuthenticator({ rpId: RP_ID, origin: ORIGIN });
    const agentKeys = await generateP256KeyPair();
    const agentPublicJwk = await exportPublicJwk(agentKeys.publicKey);
    const rootRequest: MandateRootRequest = {
      request_id: "01J00000000000000000000001",
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
      iat: NOW - 60,
      exp: NOW + 3600,
      max_depth: 2,
      max_uses: 3,
      scopes: ["mandate:refund:issue?amount_cents=5000&currencies=EUR,USD"],
      cnf: { jwk: agentPublicJwk },
    };
    rootProof = await authenticator.signRootProof(rootRequest);
    const attenuated = await attenuateOfflineProof(
      rootProof,
      agentKeys.privateKey,
      {
        scopes: ["mandate:refund:issue?amount_cents=2500&currencies=USD"],
        max_depth: 1,
        max_uses: 2,
        exp: NOW + 1800,
        iat: NOW - 30,
      },
      { registry: TEST_REGISTRY },
    );
    if (!attenuated.ok) throw new Error(`attenuate failed: ${attenuated.code}`);
    childProof = attenuated.proof;
  });

  // admits: algorithmic: verifies Tier 1 offline chain + narrows() int/set bounds + synchronous post-await local max_uses accounting (failed checks never burn budget).
  test("Tier 1 offline proof in _meta.mandate grants in-bounds calls and enforces local max_uses without burning on refusal", async () => {
    const mw = createMcpMandateMiddleware({
      scopeMapper: refundScopeMapper,
      registry: TEST_REGISTRY,
      now: () => NOW,
      offline: { expectedRpId: RP_ID, expectedOrigin: ORIGIN, enrolledRootKeys: [authenticator.publicKeyJwk] },
      signUrl: ({ scope }) => `https://signer.example.com/ceremony?scope=${encodeURIComponent(scope)}`,
    });

    let calls = 0;
    const execTool = async (name: string, args: Record<string, unknown>) => {
      calls += 1;
      return { content: [{ type: "text", text: `ok:${name}:${args.amountCents}` }] };
    };

    // Out-of-bounds call BEFORE uses are spent must refuse without burning max_uses
    const tooHigh = await mw.handleToolCall(
      { name: "issue_refund", arguments: { amountCents: 3000, currency: "USD" }, _meta: { mandate: childProof } },
      execTool,
    );
    expect(tooHigh.isError).toBe(true);
    const highPayload = tooHigh.structuredContent as unknown as McpMandateRequiredPayload;
    expect(highPayload.error).toBe("mandate_required");
    expect(highPayload.code).toBe("not_covered");
    expect(highPayload.sign_url).toContain("https://signer.example.com/ceremony?scope=");
    expect(calls).toBe(0);

    // Wrong currency (not in child set USD) must also refuse without burning
    const wrongCurrency = await mw.handleToolCall(
      { name: "issue_refund", arguments: { amountCents: 1000, currency: "EUR" }, _meta: { mandate: childProof } },
      execTool,
    );
    expect(wrongCurrency.isError).toBe(true);
    expect((wrongCurrency.structuredContent as unknown as McpMandateRequiredPayload).code).toBe("not_covered");
    expect(calls).toBe(0);

    // Two in-bounds calls succeed (max_uses = 2)
    const first = await mw.handleToolCall(
      { name: "issue_refund", arguments: { amountCents: 1200, currency: "USD" }, _meta: { mandate: childProof } },
      execTool,
    );
    expect(first.isError).toBeUndefined();
    const second = await mw.handleToolCall(
      { name: "issue_refund", arguments: { amountCents: 2500, currency: "USD" }, _meta: { mandate: childProof } },
      execTool,
    );
    expect(second.isError).toBeUndefined();
    expect(calls).toBe(2);

    // Third call exhausts local max_uses and surfaces sign_url
    const third = await mw.handleToolCall(
      { name: "issue_refund", arguments: { amountCents: 100, currency: "USD" }, _meta: { mandate: childProof } },
      execTool,
    );
    expect(third.isError).toBe(true);
    const thirdPayload = third.structuredContent as unknown as McpMandateRequiredPayload;
    expect(thirdPayload.code).toBe("exhausted");
    expect(thirdPayload.sign_url).toContain("https://signer.example.com/ceremony");
    expect(calls).toBe(2);
  });

  // admits: algorithmic: proves tampered signatures, expired proofs, and malformed _meta.mandate fail closed and never mint sign_url on cryptographic tamper.
  test("Tier 1 tampered proof and malformed credential reject fail-closed without minting sign_url", async () => {
    let signUrlCalls = 0;
    const mw = createMcpMandateMiddleware({
      scopeMapper: refundScopeMapper,
      registry: TEST_REGISTRY,
      now: () => NOW,
      offline: { expectedRpId: RP_ID, expectedOrigin: ORIGIN, enrolledRootKeys: [authenticator.publicKeyJwk] },
      signUrl: ({ scope }) => {
        signUrlCalls += 1;
        return `https://signer.example.com/sign?scope=${encodeURIComponent(scope)}`;
      },
    });

    // Tamper root request scope bytes after signing
    const tampered: MandateOfflineProof = {
      ...rootProof,
      root: {
        ...rootProof.root,
        request: {
          ...rootProof.root.request,
          scopes: ["mandate:refund:issue?amount_cents=999999&currencies=EUR,GBP,USD"],
        },
      },
    };
    let ran = false;
    const resTampered = await mw.handleToolCall(
      { name: "issue_refund", arguments: { amountCents: 500, currency: "USD" }, _meta: { mandate: tampered } },
      async () => { ran = true; return { content: [] }; },
    );
    expect(ran).toBe(false);
    expect(resTampered.isError).toBe(true);
    const tamperedPayload = resTampered.structuredContent as unknown as McpMandateRequiredPayload;
    expect(tamperedPayload.code).toBe("challenge_mismatch");
    expect(tamperedPayload.sign_url).toBeNull();
    expect(signUrlCalls).toBe(0);

    // Malformed _meta.mandate value fails closed with invalid_credential
    const resMalformed = await mw.handleToolCall(
      { name: "issue_refund", arguments: { amountCents: 500, currency: "USD" }, _meta: { mandate: "not-a-valid-mandate" } },
      async () => { ran = true; return { content: [] }; },
    );
    expect(ran).toBe(false);
    expect((resMalformed.structuredContent as unknown as McpMandateRequiredPayload).code).toBe("invalid_credential");
    expect(signUrlCalls).toBe(0);

    // Expired proof IS eligible for sign_url renewal
    const expiredMw = createMcpMandateMiddleware({
      scopeMapper: refundScopeMapper,
      registry: TEST_REGISTRY,
      now: () => NOW + 10_000,
      offline: { expectedRpId: RP_ID, expectedOrigin: ORIGIN, enrolledRootKeys: [authenticator.publicKeyJwk] },
      signUrl: () => "https://signer.example.com/renew",
    });
    const resExpired = await expiredMw.handleToolCall(
      { name: "issue_refund", arguments: { amountCents: 500, currency: "USD" }, _meta: { mandate: childProof } },
      async () => { ran = true; return { content: [] }; },
    );
    expect(ran).toBe(false);
    const expiredPayload = resExpired.structuredContent as unknown as McpMandateRequiredPayload;
    expect(expiredPayload.code).toBe("expired");
    expect(expiredPayload.sign_url).toBe("https://signer.example.com/renew");
  });

  // admits: boundary-io: exercises real Fetch Request/Response headers (X-Mandate, X-Mandate-Proof), header stripping before upstream, Tier 2 Authority spend + JWKS stamp verify + sign_url, and secret redaction.
  test("Tier 2 online Authority via Fetch HTTP gateway verifies X-Mandate, strips headers upstream, verifies JWKS stamp, and returns sign_url on denial", async () => {
    const authority = createMemoryAuthority({
      registry: TEST_REGISTRY,
      now: () => NOW,
      issuer: "https://authority.example.com",
      signUrlBase: "https://authority.example.com/sign",
      rpId: RP_ID,
      origin: ORIGIN,
    });
    authority.registerPasskey(authenticator.credentialId, authenticator.publicKeyJwk);

    const rootReq: MandateRootRequest = {
      request_id: "01J00000000000000000000002",
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
      iat: NOW - 10,
      exp: NOW + 3600,
      max_depth: 1,
      max_uses: 1,
      scopes: ["mandate:refund:issue?amount_cents=2000&currencies=USD"],
    };
    const assertion = await authenticator.signChallengeContract(await rootRequestDigest(rootReq));
    const minted = await authority.mintRoot({ request: rootReq, assertion });
    if (minted._tag !== "minted") throw new Error(`mintRoot failed: ${minted.code}`);

    const seenUpstreamHeaders: Array<Record<string, string | null>> = [];
    const upstream = async (req: Request): Promise<Response> => {
      seenUpstreamHeaders.push({
        mandate: req.headers.get("x-mandate"),
        proof: req.headers.get("x-mandate-proof"),
        session: req.headers.get("x-mandate-session"),
      });
      const body = (await req.json()) as JsonRpcRequest;
      return Response.json({
        jsonrpc: "2.0",
        id: body.id ?? null,
        result: { content: [{ type: "text", text: "executed" }] },
      });
    };

    const mw = createMcpMandateMiddleware({
      scopeMapper: refundScopeMapper,
      registry: TEST_REGISTRY,
      now: () => NOW,
      offline: { enrolledRootKeys: [authenticator.publicKeyJwk] },
      online: {
        authority,
        defaultSession: "mcp:session-a",
        verifyStamp: { enabled: true, expectedOrgId: authority.orgId, expectedIssuer: authority.issuer },
        requestOnDenied: true,
      },
    });
    const fetchHandler = mw.wrapFetchHandler(upstream);

    // 1. In-bounds Tier 2 spend succeeds and strips X-Mandate* headers before upstream
    const okRes = await fetchHandler(
      new Request("https://gateway.example.com/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-mandate": minted.handle,
          "x-mandate-session": "mcp:session-a",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "issue_refund", arguments: { amountCents: 1500, currency: "USD" } },
        }),
      }),
    );
    const okJson = (await okRes.json()) as JsonRpcResponse;
    expect((okJson.result as { content: Array<{ text: string }> }).content[0]?.text).toBe("executed");
    expect(seenUpstreamHeaders).toEqual([{ mandate: null, proof: null, session: null }]);

    // 2. Second call with same 1-use handle is exhausted -> denied with real Authority sign_url and ZERO bearer handle leakage
    const exhaustedRes = await fetchHandler(
      new Request("https://gateway.example.com/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-mandate": minted.handle,
          "x-mandate-session": "mcp:session-a",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "issue_refund", arguments: { amountCents: 500, currency: "USD" } },
        }),
      }),
    );
    const exhaustedText = await exhaustedRes.text();
    expect(exhaustedText).not.toContain(minted.handle);
    expect(exhaustedText).not.toContain("mnd_");
    expect(exhaustedText).not.toContain("mct_");
    const exhaustedRpc = JSON.parse(exhaustedText) as JsonRpcResponse;
    const payload = (exhaustedRpc.result as { structuredContent: McpMandateRequiredPayload }).structuredContent;
    expect(payload.error).toBe("mandate_required");
    expect(payload.code).toBe("exhausted");
    expect(payload.sign_url).toStartWith("https://authority.example.com/sign/");
    expect(payload.request_id).not.toBeNull();
    expect(seenUpstreamHeaders.length).toBe(1);

    // 3. Base64url-encoded Tier 1 proof in X-Mandate-Proof header succeeds
    const b64Proof = base64UrlEncode(utf8Encode(JSON.stringify(rootProof)));
    const b64Res = await fetchHandler(
      new Request("https://gateway.example.com/mcp", {
        method: "POST",
        headers: { "content-type": "application/json", "x-mandate-proof": b64Proof },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "issue_refund", arguments: { amountCents: 4000, currency: "EUR" } },
        }),
      }),
    );
    const b64Json = (await b64Res.json()) as JsonRpcResponse;
    expect((b64Json.result as { content: Array<{ text: string }> }).content[0]?.text).toBe("executed");
    expect(seenUpstreamHeaders.length).toBe(2);
    expect(seenUpstreamHeaders[1]?.proof).toBeNull();
  });

  // admits: boundary-io: exercises JSON-RPC 2.0 single, batch, non-tools/call passthrough, jsonrpc_error mode, and McpServer wrapToolHandler.
  test("JSON-RPC batch, passthrough, jsonrpc_error mode, lazy constructor, and wrapToolHandler", async () => {
    let fetchCalled = false;
    const mw = createMcpMandateMiddleware({
      scopeMapper: refundScopeMapper,
      registry: TEST_REGISTRY,
      now: () => NOW,
      responseMode: "jsonrpc_error",
      offline: { enrolledRootKeys: [authenticator.publicKeyJwk] },
      online: {
        client: {
          baseUrl: "https://authority.example.com",
          fetch: (async () => { fetchCalled = true; throw new Error("unexpected fetch"); }) as unknown as typeof fetch,
        },
      },
      signUrl: () => "https://signer.example.com/sign",
    });
    expect(fetchCalled).toBe(false);

    // Batch with initialize (passthrough), unmapped health_check (allowed), and missing-mandate issue_refund (denied)
    const batchRes = await mw.handleJsonRpc(
      [
        { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
        { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "health_check", arguments: {} } },
        { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "issue_refund", arguments: { amountCents: 100, currency: "USD" } } },
      ],
      async (req) => ({ jsonrpc: "2.0", id: req.id ?? null, result: { method: req.method } }),
    );
    expect(Array.isArray(batchRes)).toBe(true);
    const list = batchRes as ReadonlyArray<JsonRpcResponse>;
    expect(list).toHaveLength(3);
    expect(list[0]?.result).toEqual({ method: "initialize" });
    expect(list[1]?.result).toEqual({ method: "tools/call" });
    expect(list[2]?.error?.code).toBe(-32003);
    expect((list[2]?.error?.data as McpMandateRequiredPayload).code).toBe("missing_mandate");
    expect((list[2]?.error?.data as McpMandateRequiredPayload).sign_url).toBe("https://signer.example.com/sign");

    // wrapToolHandler reads extra._meta.mandate cleanly
    const wrapped = mw.wrapToolHandler("issue_refund", async (args, _extra, grant) => ({
      content: [{ type: "text", text: `${grant.tier}:${args.amountCents}` }],
    }));
    const ok = await wrapped({ amountCents: 500, currency: "USD" }, { _meta: { mandate: childProof } });
    expect(ok.isError).toBeUndefined();
    expect((ok.content[0] as { text: string }).text).toBe("offline:500");

    const denied = await wrapped({ amountCents: 500, currency: "USD" }, {});
    expect(denied.isError).toBe(true);
    expect((denied.structuredContent as unknown as McpMandateRequiredPayload).code).toBe("missing_mandate");
  });
});
