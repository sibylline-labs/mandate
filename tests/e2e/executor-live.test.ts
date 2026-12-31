import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { join, resolve } from "node:path";
import {
  attenuateOfflineProof,
  exportPublicJwk,
  generateP256KeyPair,
  rootRequestDigest,
  type MandateOfflineProof,
  type MandateRootRequest,
} from "@sibylline-labs/mandate";
import { createMemoryAuthority, createSoftAuthenticator, type SoftAuthenticator } from "@sibylline-labs/mandate/testing";
import {
  createMcpMandateMiddleware,
  type JsonRpcResponse,
  type McpMandateRequiredPayload,
} from "@sibylline-labs/mandate-mcp";
import { DEMO_MANDATE_REGISTRY } from "../../examples/executor-app/scopes.js";

const REPO_ROOT = resolve(import.meta.dir, "../..");
const RP_ID = "mandate-e2e.example.com";
const ORIGIN = "https://mandate-e2e.example.com";

function randomHex(byteCount: number): string {
  const buf = crypto.getRandomValues(new Uint8Array(byteCount));
  return [...buf].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function allocatePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (addr === null || typeof addr === "string") {
        srv.close(() => reject(new Error("Failed to allocate loopback port")));
        return;
      }
      const { port } = addr;
      srv.close(() => resolvePort(port));
    });
  });
}

function parseSseOrJson(text: string): Record<string, unknown> {
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) return JSON.parse(trimmed) as Record<string, unknown>;
  const dataLines = trimmed
    .split("\n")
    .filter((line) => line.startsWith("data:"))
    .map((line) => line.slice(5).trim())
    .filter(Boolean);
  const last = dataLines.at(-1);
  if (!last) throw new Error(`Unexpected non-JSON MCP response: ${trimmed.slice(0, 200)}`);
  return JSON.parse(last) as Record<string, unknown>;
}

async function mcpPost(
  url: string,
  apiKey: string | undefined,
  body: Record<string, unknown>,
  sessionId?: string,
): Promise<{ readonly data: Record<string, unknown>; readonly sessionId: string | null }> {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  };
  if (apiKey) headers.authorization = `Bearer ${apiKey}`;
  if (sessionId) headers["mcp-session-id"] = sessionId;
  const res = await fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
  const text = await res.text();
  if (!res.ok) throw new Error(`MCP HTTP ${res.status}: ${text.slice(0, 300)}`);
  return { data: parseSseOrJson(text), sessionId: res.headers.get("mcp-session-id") };
}

interface ExecutorCallResult {
  readonly ok: boolean;
  readonly value?: unknown;
  readonly error?: unknown;
}

async function callExecutorTool(
  mcpUrl: string,
  apiKey: string | undefined,
  sessionId: string,
  path: string,
  input: Record<string, unknown>,
  rpcId: number,
): Promise<ExecutorCallResult> {
  const { data: rpc } = await mcpPost(
    mcpUrl,
    apiKey,
    {
      jsonrpc: "2.0",
      id: rpcId,
      method: "tools/call",
      params: { name: "call", arguments: { calls: { path, input } } },
    },
    sessionId,
  );
  if (rpc.error) {
    return { ok: false, error: rpc.error };
  }
  const result = rpc.result as { content?: Array<{ text?: string }>; isError?: boolean };
  const firstText = result.content?.[0]?.text;
  if (!firstText) {
    return { ok: !result.isError, value: result };
  }
  const envelope = JSON.parse(firstText) as {
    status?: string;
    execution?: {
      ok?: boolean;
      value?: { ok?: boolean; value?: unknown; error?: unknown };
      error?: unknown;
    };
    error?: unknown;
  };
  if (envelope.execution) {
    if (!envelope.execution.ok) {
      return { ok: false, error: envelope.execution.error ?? envelope };
    }
    const inner = envelope.execution.value;
    if (inner && typeof inner === "object" && "ok" in inner) {
      return { ok: Boolean(inner.ok), value: inner.value, error: inner.error };
    }
    return { ok: true, value: inner };
  }
  return { ok: !result.isError && envelope.status === "completed", value: envelope, error: envelope.error };
}

async function waitForExecutorReady(mcpUrl: string, apiKey: string | undefined, timeoutMs = 20_000): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  let lastError = "not started";
  while (Date.now() < deadline) {
    try {
      const res = await mcpPost(mcpUrl, apiKey, {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "mandate-e2e", version: "0.1.0" },
        },
      });
      if (res.data.result && res.sessionId) return res.sessionId;
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    await Bun.sleep(200);
  }
  throw new Error(`executor serve did not become ready within ${timeoutMs}ms: ${lastError}`);
}

describe("Live local Executor E2E (@sibylline-labs/mandate-executor + @sibylline-labs/mandate-mcp)", () => {
  const scratchDir = join(REPO_ROOT, "data/scratch", `executor-e2e-${randomHex(6)}`);
  let executorProc: ReturnType<typeof Bun.spawn> | null = null;
  let authorityServer: ReturnType<typeof Bun.serve> | null = null;
  let mcpUrl = "";
  let mcpSessionId = "";
  let apiKey: string | undefined;
  let appSlug = "";
  let authorityUrl = "";
  let authenticator: SoftAuthenticator;
  let rootProof: MandateOfflineProof;
  let childProof: MandateOfflineProof;
  let authority: ReturnType<typeof createMemoryAuthority>;
  const authorityRequests: Array<{ readonly scope: string; readonly sign_url: string; readonly request_id: string }> = [];
  const authorityUses: Array<{ readonly scope: string; readonly outcome: string }> = [];
  let nextRpcId = 10;

  beforeAll(async () => {
    mkdirSync(scratchDir, { recursive: true });
    const now = () => Math.floor(Date.now() / 1000);

    // 1. Create soft authenticator + Tier 1 offline attenuated proof + live Tier 2 Authority HTTP server
    authenticator = await createSoftAuthenticator({ rpId: RP_ID, origin: ORIGIN });
    const agentKeys = await generateP256KeyPair();
    const agentJwk = await exportPublicJwk(agentKeys.publicKey);
    const ts = now();
    const rootRequest: MandateRootRequest = {
      request_id: "01J00000000000000000000101",
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000101" },
      iat: ts - 30,
      exp: ts + 3600,
      max_depth: 2,
      max_uses: 5,
      scopes: [
        "mandate:refund:issue?amount_cents=10000&currencies=EUR,USD",
        "mandate:github:merge?repo=github:acme",
      ],
      cnf: { jwk: agentJwk },
    };
    rootProof = await authenticator.signRootProof(rootRequest);
    const attenuated = await attenuateOfflineProof(
      rootProof,
      agentKeys.privateKey,
      {
        scopes: [
          "mandate:refund:issue?amount_cents=2500&currencies=USD",
          "mandate:github:merge?branch=main&labels=approved&repo=github:acme/payments",
        ],
        max_depth: 1,
        max_uses: 2,
        exp: ts + 1800,
        iat: ts - 10,
      },
      { registry: DEMO_MANDATE_REGISTRY },
    );
    if (!attenuated.ok) throw new Error(`attenuate failed: ${attenuated.code}`);
    childProof = attenuated.proof;

    authority = createMemoryAuthority({
      registry: DEMO_MANDATE_REGISTRY,
      now,
      issuer: "https://authority.mandate-e2e.example.com",
      signUrlBase: "https://authority.mandate-e2e.example.com/sign",
      rpId: RP_ID,
      origin: ORIGIN,
    });
    authority.registerPasskey(authenticator.credentialId, authenticator.publicKeyJwk);

    authorityServer = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: async (req) => {
        const url = new URL(req.url);
        if (req.method === "GET" && url.pathname === "/.well-known/jwks.json") {
          return Response.json(await authority.jwks());
        }
        if (req.method === "POST" && url.pathname === "/v1/mandates/use") {
          const body = (await req.json()) as Parameters<typeof authority.use>[0];
          const res = await authority.use(body);
          authorityUses.push({ scope: body.scope, outcome: res._tag === "granted" ? "granted" : res.code });
          return Response.json(res, { status: res._tag === "granted" ? 200 : 403 });
        }
        if (req.method === "POST" && url.pathname === "/v1/mandates/requests") {
          const body = (await req.json()) as Parameters<typeof authority.createRequest>[0];
          const created = await authority.createRequest(body);
          authorityRequests.push({
            scope: body.terms.scopes[0] ?? "",
            sign_url: created.sign_url,
            request_id: created.request_id,
          });
          return Response.json(created, { status: 201 });
        }
        return new Response("Not Found", { status: 404 });
      },
    });
    authorityUrl = `http://127.0.0.1:${authorityServer.port}`;

    // 2. Connect to EXECUTOR_E2E_URL if provided, else spawn isolated local `executor serve`
    const externalUrl = process.env.EXECUTOR_E2E_URL;
    if (externalUrl) {
      mcpUrl = externalUrl;
      apiKey = process.env.EXECUTOR_E2E_API_KEY;
    } else {
      const port = await allocatePort();
      const dataDir = join(scratchDir, "executor-data");
      mkdirSync(dataDir, { recursive: true });
      apiKey = `e2e_${randomHex(16)}`;
      const encKey = randomHex(32);
      const env: Record<string, string> = {};
      for (const [k, v] of Object.entries(process.env)) {
        if (v !== undefined && k !== "EXECUTOR_KEY_STORAGE") env[k] = v;
      }
      env.EXECUTOR_DATA_DIR = dataDir;
      env.EXECUTOR_PORT = String(port);
      env.EXECUTOR_API_KEY = apiKey;
      env.EXECUTOR_ENCRYPTION_KEY = encKey;
      executorProc = Bun.spawn(["executor", "serve"], {
        env,
        stdout: "pipe",
        stderr: "pipe",
      });
      mcpUrl = `http://127.0.0.1:${port}/mcp`;
    }
    mcpSessionId = await waitForExecutorReady(mcpUrl, apiKey);

    // 3. Bundle examples/executor-app with createMandateDemoApp wired to live loopback authority
    const entryShim = join(scratchDir, "app-entry.ts");
    writeFileSync(
      entryShim,
      `import { createMandateDemoApp } from ${JSON.stringify(join(REPO_ROOT, "examples/executor-app/index.ts"))};\n` +
        `export * from ${JSON.stringify(join(REPO_ROOT, "examples/executor-app/index.ts"))};\n` +
        `export default createMandateDemoApp({\n` +
        `  authorityUrl: ${JSON.stringify(authorityUrl)},\n` +
        `  expectedRpId: ${JSON.stringify(RP_ID)},\n` +
        `  expectedOrigin: ${JSON.stringify(ORIGIN)},\n` +
        `  allowInsecureHttp: true,\n` +
        `  defaultSession: "executor:live-e2e",\n` +
        `});\n`,
      "utf8",
    );
    const built = await Bun.build({
      entrypoints: [entryShim],
      target: "browser",
      format: "esm",
      external: ["apps", "apps/*"],
    });
    if (!built.success) {
      throw new Error(`Bun.build failed: ${built.logs.map((l) => l.message).join("; ")}`);
    }
    const bundledIndex = await built.outputs[0]!.text();

    // Assemble complete Executor app files (server bundle + migrations + schema + React 19 UI)
    const appDir = join(REPO_ROOT, "examples/executor-app");
    const deployFiles = [
      {
        path: "package.json",
        content: JSON.stringify(
          {
            name: "mandate-executor-app",
            version: "0.1.0",
            type: "module",
            dependencies: {
              apps: "0.0.1-beta.143",
              react: "19.3.1",
              "react-dom": "19.3.1",
            },
          },
          null,
          2,
        ),
      },
      { path: "index.ts", content: bundledIndex },
      { path: "schema.ts", content: readFileSync(join(appDir, "schema.ts"), "utf8") },
      {
        path: "migrations/0001_mandate_audit.sql",
        content: readFileSync(join(appDir, "migrations/0001_mandate_audit.sql"), "utf8"),
      },
      { path: "ui/index.html", content: readFileSync(join(appDir, "ui/index.html"), "utf8") },
      { path: "ui/main.tsx", content: readFileSync(join(appDir, "ui/main.tsx"), "utf8") },
      { path: "ui/panels.tsx", content: readFileSync(join(appDir, "ui/panels.tsx"), "utf8") },
      { path: "ui/passkey.ts", content: readFileSync(join(appDir, "ui/passkey.ts"), "utf8") },
      { path: "ui/style.css", content: readFileSync(join(appDir, "ui/style.css"), "utf8") },
      { path: "ui/assets.d.ts", content: readFileSync(join(appDir, "ui/assets.d.ts"), "utf8") },
      { path: "ui/icon.svg", content: readFileSync(join(appDir, "ui/icon.svg"), "utf8") },
    ];

    const created = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      "tools.executor.appManagement.create",
      { body: { name: "mandatedemo", files: deployFiles } },
      nextRpcId++,
    );
    if (!created.ok) {
      throw new Error(`appManagement.create failed: ${JSON.stringify(created.error)}`);
    }
    const createdObj = created.value as { id: string; slug: string };
    appSlug = createdObj.slug;
    const deployed = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      "tools.executor.appManagement.deploy",
      { path: { app: createdObj.id }, body: { files: deployFiles } },
      nextRpcId++,
    );
    if (!deployed.ok) {
      throw new Error(`appManagement.deploy failed: ${JSON.stringify(deployed.error)}`);
    }
    const listed = await mcpPost(
      mcpUrl,
      apiKey,
      { jsonrpc: "2.0", id: nextRpcId++, method: "tools/call", params: { name: "search", arguments: { namespace: appSlug, limit: 20 } } },
      mcpSessionId,
    );
    const searchText = (listed.data.result as { content?: Array<{ text?: string }> })?.content?.[0]?.text ?? "";
    if (!searchText.includes("refunds.issue")) {
      throw new Error(`Deployed app tools missing refunds.issue. search(${appSlug})=${searchText}`);
    }
  }, 45_000);

  afterAll(async () => {
    authorityServer?.stop(true);
    if (executorProc !== null) {
      executorProc.kill();
      await executorProc.exited.catch(() => undefined);
    }
    if (existsSync(scratchDir)) rmSync(scratchDir, { recursive: true, force: true });
  });

  // admits: integration: executes real local `executor serve` workerd app with `withMandateApprovals` proving Tier 1 in-bounds autonomous execution (0 click-prompt), out-of-bounds denial + real sign_url, max_uses exhaustion, and tamper rejection.
  test("live Executor workerd app executes in-bounds Tier 1 autonomously, blocks out-of-bounds with real sign_url, and rejects tamper", async () => {
    const childJson = JSON.stringify(childProof);

    // 1. Out-of-bounds int (4000 > 2500) -> blocked before handler runs, triggers live Authority sign_url request
    const reqCountBefore = authorityRequests.length;
    const overLimit = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      `tools.${appSlug}.refunds.issue`,
      { orderId: "ord_over", amountCents: 4000, currency: "USD", _mandate: childJson },
      nextRpcId++,
    );
    expect(overLimit.ok).toBe(false);
    expect(JSON.stringify(overLimit.error)).toMatch(/ToolBlocked|denied|blocked/i);
    expect(authorityRequests.length).toBe(reqCountBefore + 1);
    expect(authorityRequests.at(-1)?.sign_url).toStartWith("https://authority.mandate-e2e.example.com/sign/");
    expect(authorityRequests.at(-1)?.scope).toBe("mandate:refund:issue?amount_cents=4000&currencies=USD");

    // 2. Out-of-bounds set (EUR not in child set USD) & ref (evil/repo not under acme/payments) -> blocked
    const wrongCurrency = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      `tools.${appSlug}.refunds.issue`,
      { orderId: "ord_eur", amountCents: 500, currency: "EUR", _mandate: childJson },
      nextRpcId++,
    );
    expect(wrongCurrency.ok).toBe(false);
    expect(JSON.stringify(wrongCurrency.error)).toMatch(/ToolBlocked|denied|blocked/i);

    const wrongRepo = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      `tools.${appSlug}.github.mergePr`,
      { repo: "evil/other", prNumber: 7, branch: "main", labels: ["approved"], _mandate: childJson },
      nextRpcId++,
    );
    expect(wrongRepo.ok).toBe(false);
    expect(JSON.stringify(wrongRepo.error)).toMatch(/ToolBlocked|denied|blocked/i);

    // 3. Tampered proof (mutated scope + missing UV flag) -> blocked with ZERO sign_url minted
    const reqCountBeforeTamper = authorityRequests.length;
    const tamperedProof: MandateOfflineProof = {
      ...childProof,
      root: {
        ...childProof.root,
        webauthn: { ...childProof.root.webauthn, signature: "AAAA" },
      },
    };
    const tamperedRes = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      `tools.${appSlug}.refunds.issue`,
      { orderId: "ord_tamper", amountCents: 100, currency: "USD", _mandate: JSON.stringify(tamperedProof) },
      nextRpcId++,
    );
    expect(tamperedRes.ok).toBe(false);
    expect(JSON.stringify(tamperedRes.error)).toMatch(/ToolBlocked|denied|blocked/i);
    expect(authorityRequests.length).toBe(reqCountBeforeTamper);

    const noUvProof = await authenticator.signRootProof(rootProof.root.request, { flags: 0x01 });
    const noUvRes = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      `tools.${appSlug}.refunds.issue`,
      { orderId: "ord_nouv", amountCents: 100, currency: "USD", _mandate: JSON.stringify(noUvProof) },
      nextRpcId++,
    );
    expect(noUvRes.ok).toBe(false);
    expect(JSON.stringify(noUvRes.error)).toMatch(/ToolBlocked|denied|blocked/i);
    expect(authorityRequests.length).toBe(reqCountBeforeTamper);

    // 4. In-bounds Tier 1 calls execute autonomously (0 click-prompt) and persist to SQLite (max_uses = 2)
    const refundOk = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      `tools.${appSlug}.refunds.issue`,
      { orderId: "ord_ok_1", amountCents: 1500, currency: "USD", _mandate: childJson },
      nextRpcId++,
    );
    expect(refundOk.ok).toBe(true);
    expect((refundOk.value as { orderId: string; amountCents: number }).amountCents).toBe(1500);

    const mergeOk = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      `tools.${appSlug}.github.mergePr`,
      { repo: "acme/payments", prNumber: 42, branch: "main", labels: ["approved"], _mandate: childJson },
      nextRpcId++,
    );
    expect(mergeOk.ok).toBe(true);
    expect((mergeOk.value as { repo: string; prNumber: number }).prNumber).toBe(42);

    // 4b. Third in-bounds call with the same max_uses=2 offline proof exhausts the in-isolate budget
    const reqCountBeforeExhaust = authorityRequests.length;
    const exhaustedOffline = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      `tools.${appSlug}.refunds.issue`,
      { orderId: "ord_exhaust_3", amountCents: 100, currency: "USD", _mandate: childJson },
      nextRpcId++,
    );
    expect(exhaustedOffline.ok).toBe(false);
    expect(JSON.stringify(exhaustedOffline.error)).toMatch(/ToolBlocked|denied|blocked/i);
    expect(authorityRequests.length).toBe(reqCountBeforeExhaust + 1);
    expect(authorityRequests.at(-1)?.sign_url).toStartWith("https://authority.mandate-e2e.example.com/sign/");

    // 5. Inspect, verify, and audit tools on the deployed Executor app
    const inspected = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      `tools.${appSlug}.mandate.inspect`,
      { proofJson: childJson },
      nextRpcId++,
    );
    expect(inspected.ok).toBe(true);
    expect((inspected.value as { validShape: boolean; linkCount: number }).validShape).toBe(true);
    expect((inspected.value as { linkCount: number }).linkCount).toBe(1);

    const verifiedDry = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      `tools.${appSlug}.mandate.verify`,
      { proofJson: childJson, requiredScope: "mandate:refund:issue?amount_cents=1200&currencies=USD" },
      nextRpcId++,
    );
    expect(verifiedDry.ok).toBe(true);
    expect((verifiedDry.value as { ok: boolean }).ok).toBe(true);

    const decisions = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      `tools.${appSlug}.mandate.recentDecisions`,
      { limit: 20 },
      nextRpcId++,
    );
    expect(decisions.ok).toBe(true);
    expect((decisions.value as Array<{ decision: string }>).some((d) => d.decision === "approved")).toBe(true);

    // Verify SQLite recorded ONLY the authorized executions (never blocked/tampered attempts)
    const listedRefunds = await callExecutorTool(mcpUrl, apiKey, mcpSessionId, `tools.${appSlug}.refunds.list`, { limit: 20 }, nextRpcId++);
    expect(listedRefunds.ok).toBe(true);
    expect((listedRefunds.value as Array<{ orderId: string }>).map((r) => r.orderId)).toEqual(["ord_ok_1"]);

    const listedMerges = await callExecutorTool(mcpUrl, apiKey, mcpSessionId, `tools.${appSlug}.github.listMerges`, { limit: 20 }, nextRpcId++);
    expect(listedMerges.ok).toBe(true);
    expect((listedMerges.value as Array<{ repo: string }>).map((m) => m.repo)).toEqual(["acme/payments"]);
  }, 30_000);

  // admits: boundary-io: exercises Tier 2 online mnd_ handle spend from live Executor workerd app to loopback Authority AND @sibylline-labs/mandate-mcp Fetch gateway fronting live Executor /mcp.
  test("live Tier 2 online handle spend + @sibylline-labs/mandate-mcp Fetch gateway fronting live Executor /mcp", async () => {
    const ts = Math.floor(Date.now() / 1000);
    const rootReq: MandateRootRequest = {
      request_id: "01J00000000000000000000102",
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000101" },
      iat: ts - 10,
      exp: ts + 3600,
      max_depth: 1,
      max_uses: 1,
      scopes: ["mandate:refund:issue?amount_cents=3000&currencies=USD"],
    };
    const assertion = await authenticator.signChallengeContract(await rootRequestDigest(rootReq));
    const minted = await authority.mintRoot({ request: rootReq, assertion });
    if (minted._tag !== "minted") throw new Error(`mintRoot failed: ${minted.code}`);

    // 1. Live Tier 2 online handle spends against loopback Authority from inside Executor workerd
    const onlineOk = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      `tools.${appSlug}.refunds.issue`,
      { orderId: "ord_online_1", amountCents: 2000, currency: "USD", _mandate: minted.handle },
      nextRpcId++,
    );
    expect(onlineOk.ok).toBe(true);
    expect(authorityUses.some((u) => u.outcome === "granted" && u.scope.includes("amount_cents=2000"))).toBe(true);

    // 2. Second spend with same 1-use handle is exhausted -> denied + sign_url requested + zero mnd_ leak
    const reqCountBefore = authorityRequests.length;
    const onlineExhausted = await callExecutorTool(
      mcpUrl,
      apiKey,
      mcpSessionId,
      `tools.${appSlug}.refunds.issue`,
      { orderId: "ord_online_2", amountCents: 500, currency: "USD", _mandate: minted.handle },
      nextRpcId++,
    );
    expect(onlineExhausted.ok).toBe(false);
    expect(JSON.stringify(onlineExhausted.error)).toMatch(/ToolBlocked|denied|blocked/i);
    expect(JSON.stringify(onlineExhausted)).not.toContain(minted.handle);
    expect(JSON.stringify(onlineExhausted)).not.toContain("mnd_");
    expect(authorityRequests.length).toBe(reqCountBefore + 1);

    // 3. @sibylline-labs/mandate-mcp Fetch gateway fronting live Executor /mcp
    const gateway = createMcpMandateMiddleware({
      scopeMapper: (toolName, args) => {
        if (toolName !== "call") return null;
        const callSpec = args.calls as { path?: string; input?: Record<string, unknown> } | undefined;
        if (callSpec?.path === `tools.${appSlug}.refunds.list`) {
          return "mandate:refund:issue?amount_cents=500&currencies=USD";
        }
        return null;
      },
      registry: DEMO_MANDATE_REGISTRY,
      offline: { expectedRpId: RP_ID, expectedOrigin: ORIGIN, enrolledRootKeys: [authenticator.publicKeyJwk] },
      online: {
        client: { baseUrl: authorityUrl, allowInsecureHttp: true },
        requestOnDenied: true,
      },
    });

    const seenUpstreamMandateHeaders: Array<string | null> = [];
    const guardedFetch = gateway.wrapFetchHandler(async (req) => {
      seenUpstreamMandateHeaders.push(req.headers.get("x-mandate"));
      const upstreamHeaders = new Headers(req.headers);
      if (apiKey) upstreamHeaders.set("authorization", `Bearer ${apiKey}`);
      upstreamHeaders.set("mcp-session-id", mcpSessionId);
      upstreamHeaders.set("accept", "application/json, text/event-stream");
      return fetch(mcpUrl, { method: req.method, headers: upstreamHeaders, body: await req.text() });
    });

    // Missing mandate at MCP gateway -> immediate structured mandate_required + real sign_url (never hits upstream)
    const deniedRes = await guardedFetch(
      new Request("https://gateway.local/mcp", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 901,
          method: "tools/call",
          params: { name: "call", arguments: { calls: { path: `tools.${appSlug}.refunds.list`, input: { limit: 5 } } } },
        }),
      }),
    );
    const deniedRpc = (await deniedRes.json()) as JsonRpcResponse;
    const deniedPayload = (deniedRpc.result as { structuredContent: McpMandateRequiredPayload }).structuredContent;
    expect(deniedPayload.error).toBe("mandate_required");
    expect(deniedPayload.code).toBe("missing_mandate");
    expect(deniedPayload.sign_url).toStartWith("https://authority.mandate-e2e.example.com/sign/");
    expect(seenUpstreamMandateHeaders).toHaveLength(0);

    // Valid Tier 1 proof in X-Mandate header -> verified at gateway, stripped before upstream, reaches live Executor /mcp!
    const allowedRes = await guardedFetch(
      new Request("https://gateway.local/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-mandate": JSON.stringify(rootProof),
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 902,
          method: "tools/call",
          params: { name: "call", arguments: { calls: { path: `tools.${appSlug}.refunds.list`, input: { limit: 5 } } } },
        }),
      }),
    );
    expect(allowedRes.ok).toBe(true);
    const allowedBody = parseSseOrJson(await allowedRes.text());
    expect(allowedBody.error).toBeUndefined();
    expect(seenUpstreamMandateHeaders).toEqual([null]);
  }, 30_000);
});
