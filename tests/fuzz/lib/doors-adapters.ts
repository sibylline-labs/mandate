/** One call per outcome of the MCP, Executor, and payment packages, each with its exact expected code. */

import * as m from "../../../packages/core/dist/index.js";
import * as ex from "../../../packages/executor/dist/core.js";
import { runLab, runMandateConcurrencyDst } from "../../../packages/lab/dist/index.js";
import * as mcp from "../../../packages/mcp/dist/index.js";
import * as pay from "../../../packages/payments/dist/index.js";
import { forgeJws, forgeLink, forgeRoot, newKeys, NOW, ORIGIN, rootRequest, RP_ID, type Key } from "./forge.js";
import type { Oracle } from "./oracle.js";

const TOOL = "mandate:tool:call?tool=pay";
const ULID = "01J00000000000000000000001";
const HANDLE = m.formatMandateHandle(ULID, "Q".repeat(43));
const OFFLINE = { expectedRpId: RP_ID, expectedOrigin: ORIGIN, allowUnenrolledRoot: true };
const CLAIMS = { use_id: ULID, mandate_id: ULID, root_id: ULID, scope: TOOL, chain_digest: "a".repeat(43), iat: NOW, iss: "https://a.test", org_id: "org_1" };

interface Setup {
  readonly holder: Key;
  readonly issuer: Key;
  readonly proof: m.MandateOfflineProof;
  readonly granted: m.MandateUseGranted;
  readonly jwks: m.MandateJwks;
}

async function setup(): Promise<Setup> {
  const [holder, issuer] = (await newKeys(2)) as [Key, Key];
  return {
    holder,
    issuer,
    proof: await forgeRoot(holder, rootRequest({ scopes: [TOOL], max_uses: 2 })),
    granted: { _tag: "granted", id: ULID, use_id: ULID, root_id: ULID, scope: TOOL, chain_digest: CLAIMS.chain_digest, used_at: NOW, attestation: await forgeJws(issuer, { alg: "ES256", kid: "k1", typ: "mandate-use+jws" }, CLAIMS) },
    jwks: { keys: [{ ...issuer.jwk, kid: "k1" }] },
  };
}

interface GuardOptions {
  readonly online?: Record<string, unknown>;
  readonly offline?: Record<string, unknown>;
  readonly signUrl?: unknown;
}
type Outcome = { readonly ok: boolean; readonly code: string; readonly tamper: boolean | null; readonly url: string | null; readonly tier: string | null };
/** The MCP and Executor verifiers make the same promises, so the same table runs against both. */
type Guard = (options: GuardOptions) => (credential: unknown, scope?: unknown, session?: string) => Promise<Outcome>;

const outcomeOf = (r: mcp.McpVerifyResult | ex.MandateVerifyResult): Outcome =>
  r.ok ? { ok: true, code: "ok", tamper: null, url: null, tier: r.grant.tier } : { ok: false, code: r.code, tamper: r.tamper, url: r.required.sign_url, tier: null };

const GUARDS: Readonly<Record<string, Guard>> = {
  mcp: (options) => {
    let scope: unknown = TOOL;
    const guard = mcp.createMcpMandateMiddleware({ now: () => NOW, ...options, scopeMapper: () => scope as string } as mcp.McpMandateOptions);
    return async (credential, over = TOOL, session) => {
      scope = over;
      return outcomeOf(await guard.verify({ name: "pay", arguments: {}, ...(credential === undefined ? {} : { _meta: { mandate: credential } }) }, session === undefined ? {} : { sessionId: session }));
    };
  },
  executor: (options) => {
    const verifier = ex.createMandateVerifier({ now: () => NOW, ...options } as ex.MandateVerifierOptions);
    return async (credential, scope = TOOL, session) =>
      outcomeOf(await verifier.verify({ toolName: "pay", requiredScope: scope as string, extracted: ex.extractCredentialFromInput({ _mandate: credential }), ...(session === undefined ? {} : { session }) }));
  },
};

export async function guardDoors(o: Oracle): Promise<void> {
  const { proof, granted, jwks, holder, issuer } = await setup();
  for (const [kind, make] of Object.entries(GUARDS)) {
    const see = (name: string, got: Outcome, code: string, tamper: boolean | null, url: string | null = null): void => {
      o.code(`${kind} ${name}`, got.code, code);
      o.same(`${kind} ${name} tamper and url`, [got.tamper, got.url], [tamper, url]);
    };
    const signUrl = "https://sign.example/";
    const guard = make({ offline: OFFLINE, signUrl });
    see("no credential", await guard(undefined), "missing_mandate", false, signUrl);
    const encoded = m.base64UrlEncode(m.utf8Encode(JSON.stringify(proof)));
    for (const [name, credential] of Object.entries({ "null": null, "empty text": "", "number": 7, "list": [proof], "text": "hello", "handle with a tail": `${HANDLE}x`, "broken json": "{", "json of a number": "7", "encoded text": m.base64UrlEncode(m.utf8Encode("hello")), "not utf-8": "_w", "empty object": {}, "handle in object": { handle: "mnd_x" }, "oversized": "a".repeat(65_537), "nested three deep": JSON.stringify(JSON.stringify(JSON.stringify(proof))) })) {
      see(name, await guard(credential), "invalid_credential", true);
    }
    const fresh = (): ReturnType<Guard> => make({ offline: OFFLINE });
    for (const [name, credential] of Object.entries({ "object": proof, "wrapped": { proof }, "json": JSON.stringify(proof), "encoded": encoded, "padded with spaces": ` ${encoded} ` })) see(name, await fresh()(credential), "ok", null);
    see("wrapped without a version", await fresh()({ proof: { ...proof, version: "x" } }), "invalid_format", true);

    const counted = make({ offline: OFFLINE, signUrl });
    see("first use", await counted(proof), "ok", null);
    see("not covered", await counted(proof, "mandate:tool:call?tool=other"), "not_covered", false, signUrl);
    see("second use", await counted(proof), "ok", null);
    see("third use", await counted(proof), "exhausted", false, signUrl);
    const uncounted = make({ offline: { ...OFFLINE, enforceLocalMaxUses: false } });
    for (let i = 0; i < 3; i += 1) see("uncounted use", await uncounted(proof), "ok", null);
    see("offline disabled", await make({ offline: { enabled: false } })(proof), "invalid_credential", true);
    see("expired", await guard(await forgeRoot(holder, rootRequest({ scopes: [TOOL], exp: NOW }))), "expired", false, signUrl);
    see("no user verification", await guard(await forgeRoot(holder, rootRequest({ scopes: [TOOL] }), { flags: 1 })), "user_verification_required", true);
    see("another origin", await guard(await forgeRoot(holder, rootRequest({ scopes: [TOOL] }), { origin: "https://evil.test" })), "origin_mismatch", true);
    for (const scope of ["", 5, `mandate:tool:call?tool=${HANDLE}`]) see("bad mapped scope", await guard(proof, scope), "scope_mapping_failed", true);
    see("no authority", await guard(HANDLE), "authority_error", true);
    see("bearer in sign url", await make({ signUrl: `https://a.test/${HANDLE}` })(undefined), "missing_mandate", false, null);
    see("empty sign url", await make({ signUrl: "" })(undefined), "missing_mandate", false, null);
    see("sign url function", await make({ signUrl: ({ scope }: { scope: string }) => `https://a.test/${scope.length}` })(undefined), "missing_mandate", false, `https://a.test/${TOOL.length}`);

    const calls: Array<{ session: string; handle: string }> = [];
    const online = (use: () => unknown, over: Record<string, unknown> = {}): ReturnType<Guard> =>
      make({ online: { authority: { use: async (body: { session: string; handle: string }) => (calls.push(body), use()), jwks: async () => jwks }, ...over } });
    see("online granted", await online(() => granted)(HANDLE), "ok", null);
    see("online session in credential", await online(() => granted)({ handle: HANDLE, session: " s1 " }, TOOL, "s2"), "ok", null);
    see("online session of the call", await online(() => granted)({ handle: HANDLE, session: " " }, TOOL, "s2"), "ok", null);
    see("online default session", await online(() => granted, { defaultSession: "s3" })(HANDLE), "ok", null);
    o.same(`${kind} online sessions`, calls.map((c) => c.session), [`${kind}:default`, "s1", "s2", "s3"]);
    see("online refused", await online(() => ({ _tag: "refused", code: "revoked" }))(HANDLE), "revoked", true);
    see("online exhausted", await online(() => ({ _tag: "refused", code: "exhausted" }))(HANDLE), "exhausted", false);
    see("online throws", await online(() => { throw new Error("down"); })(HANDLE), "authority_error", true);
    for (const junk of [null, "granted", {}, { _tag: "refused" }, { _tag: "refused", code: 5 }, { _tag: "other", code: "revoked" }]) see(`online junk ${JSON.stringify(junk)}`, await online(() => junk)(HANDLE), "authority_error", true);

    const stamped = { verifyStamp: { enabled: true, expectedOrgId: "org_1", expectedIssuer: "https://a.test" } };
    see("stamp checked", await online(() => granted, stamped)(HANDLE), "ok", null);
    see("stamp of another scope", await online(() => ({ ...granted, scope: "mandate:tool:call?tool=x" }), stamped)(HANDLE), "stamp_mismatch", true);
    see("stamp not checked", await online(() => ({ ...granted, attestation: "a.b.c" }))(HANDLE), "ok", null);
    see("stamp of another org", await online(() => granted, { verifyStamp: { enabled: true, expectedOrgId: "org_2" } })(HANDLE), "stamp_mismatch", true);
    see("stamp of another issuer", await online(() => granted, { verifyStamp: { enabled: true, expectedIssuer: "https://b.test" } })(HANDLE), "stamp_mismatch", true);
    see("stamp with pinned keys", await online(() => granted, { verifyStamp: { enabled: true, jwks: { keys: [{ ...holder.jwk, kid: "k1" }] } } })(HANDLE), "bad_signature", true);
    see("stamp with a pinned stale key", await online(() => granted, { verifyStamp: { enabled: true, jwks: { keys: [{ ...issuer.jwk, kid: "k0" }] } } })(HANDLE), "unknown_key", true);
    let fetches = 0;
    const rotating = make({ online: { authority: { use: async () => granted, jwks: async () => ((fetches += 1) === 1 ? { keys: [] } : jwks) }, ...stamped } });
    see("stamp after key rotation", await rotating(HANDLE), "ok", null);
    see("stamp with cached keys", await rotating(HANDLE), "ok", null);
    o.same(`${kind} key fetches`, fetches, 2);
    see("stamp with no key source", await make({ online: { authority: { use: async () => granted }, ...stamped } })(HANDLE), "jwks_unavailable", true);

    const requests: Array<{ terms: m.MandateRequestTerms; ttl_seconds?: number }> = [];
    const asking = (over: Record<string, unknown> = {}, sign_url = "https://dash.example/r1"): ReturnType<Guard> =>
      make({ signUrl, online: { authority: { use: async () => granted, createRequest: async (body: (typeof requests)[number]) => (requests.push(body), { request_id: "r1", sign_url, claim_token: "x", expires_at: NOW }) }, ...over } });
    see("request opened", await asking()(undefined), "missing_mandate", false, "https://dash.example/r1");
    see("request defaults", await asking({ requestDefaults: { exp_seconds: 9, max_depth: 0, max_uses: 4, ttl_seconds: 70 } })(undefined), "missing_mandate", false, "https://dash.example/r1");
    see("request url is not https", await asking({}, "http://dash.example/r1")(undefined), "missing_mandate", false, null);
    see("requests off", await asking({ requestOnDenied: false })(undefined), "missing_mandate", false, signUrl);
    see("request hook fails", await asking({ onRequestCreated: () => { throw new Error("x"); } })(undefined), "missing_mandate", false, signUrl);
    o.same(`${kind} request terms`, requests.slice(0, 2), [
      { terms: { scopes: [TOOL], exp: NOW + 3600, max_depth: 1, max_uses: 1 } },
      { terms: { scopes: [TOOL], exp: NOW + 9, max_depth: 0, max_uses: 4 }, ttl_seconds: 70 },
    ]);
  }
}

export async function mcpDoors(o: Oracle): Promise<void> {
  const { proof } = await setup();
  const make = (over: Partial<mcp.McpMandateOptions> = {}) => mcp.createMcpMandateMiddleware({ scopeMapper: (name) => (name === "free" ? null : TOOL), now: () => NOW, offline: { ...OFFLINE, enforceLocalMaxUses: false }, ...over });
  const guard = make();
  for (const bad of [null, "x", [], {}, { name: 1 }, { name: " " }, { name: "pay", arguments: "x" }]) {
    const r = await guard.verify(bad);
    o.code(`mcp params ${JSON.stringify(bad)}`, r.ok ? "ok" : r.code, "invalid_structure");
  }
  const meta = { name: "pay", _meta: { mandate: proof } };
  const seeCode = async (name: string, want: string, params: unknown, context?: mcp.McpRequestContext, g = guard): Promise<void> => {
    const r = await g.verify(params, context);
    o.code(`mcp ${name}`, r.ok ? "ok" : r.code, want);
  };
  const text = JSON.stringify(proof);
  await seeCode("in request meta", "ok", meta);
  await seeCode("in context meta", "ok", { name: "pay" }, { meta: { mandate: proof } });
  await seeCode("in header", "ok", { name: "pay" }, { headers: { "X-Mandate": text } });
  await seeCode("in second header", "ok", { name: "pay" }, { headers: new Headers({ "x-mandate-proof": text }) });
  await seeCode("header list", "ok", { name: "pay" }, { headers: { other: undefined, "x-mandate": [text] } });
  await seeCode("undefined meta falls through", "ok", { name: "pay", _meta: { mandate: undefined } }, { headers: { "x-mandate": text } });
  await seeCode("bad meta is not rescued by a header", "invalid_credential", { name: "pay", _meta: { mandate: "x" } }, { headers: { "x-mandate": text } });
  await seeCode("in arguments", "missing_mandate", { name: "pay", arguments: { _mandate: proof } });
  await seeCode("in arguments when allowed", "ok", { name: "pay", arguments: { _mandate: proof } }, {}, make({ allowArgumentFallback: true }));
  await seeCode("undefined in arguments", "missing_mandate", { name: "pay", arguments: { _mandate: undefined } }, {}, make({ allowArgumentFallback: true }));
  await seeCode("mapper throws", "scope_mapping_failed", meta, {}, make({ scopeMapper: () => { throw new Error("x"); } }));
  await seeCode("free tool", "ok", { name: "free" });

  const sessions: Array<string> = [];
  const online = make({ online: { authority: { use: async ({ session }) => (sessions.push(session), { _tag: "refused", code: "revoked" }) } } });
  const h = (over: Record<string, unknown> = {}): unknown => ({ name: "pay", _meta: { mandate: HANDLE, ...over } });
  await online.verify(h({ mandateSession: " a " }), { sessionId: "z" });
  await online.verify(h({ mandate_session: "b" }));
  await online.verify(h({ mandateSession: " " }), { headers: { "x-mandate-session": " c " }, sessionId: "z" });
  await online.verify(h(), { headers: { "x-mandate-session": " " }, sessionId: " d " });
  await online.verify(h(), { sessionId: " " });
  await online.verify({ name: "pay" }, { headers: { "x-mandate": HANDLE }, sessionId: "e" });
  o.same("mcp session sources", sessions, ["a", "b", "c", "d", " ", "e"]);

  const passed: Array<string> = [];
  const next = async (r: mcp.JsonRpcRequest): Promise<mcp.JsonRpcResponse> => (passed.push(r.method), { jsonrpc: "2.0", id: r.id ?? null, result: "ran" });
  const call = (params: unknown, id: unknown = 1): unknown => ({ jsonrpc: "2.0", id, method: "tools/call", params });
  const rpc = async (name: string, message: unknown, want: string, g = guard): Promise<void> => {
    passed.length = 0;
    const r = await g.handleJsonRpc(message, next);
    const show = (x: mcp.JsonRpcResponse): string => (x.result === "ran" ? `ran:${x.id}` : `${x.error?.code ?? "denied"}:${x.id}`);
    o.same(`rpc ${name}`, `${r === null ? "null" : Array.isArray(r) ? r.map(show).join() : show(r as mcp.JsonRpcResponse)} passed ${passed.length}`, want);
  };
  await rpc("allowed", call(meta), "ran:1 passed 1");
  await rpc("denied", call({ name: "pay" }), "denied:1 passed 0");
  await rpc("denied with an error", call({ name: "pay" }, "a"), "-32003:a passed 0", make({ responseMode: "jsonrpc_error" }));
  await rpc("denied with object id", call({ name: "pay" }, {}), "denied:null passed 0");
  await rpc("other method", { jsonrpc: "2.0", id: 2, method: "tools/list" }, "ran:2 passed 1");
  for (const bad of [null, "x", {}, { jsonrpc: "1.0", method: "tools/call" }, { jsonrpc: "2.0", method: 1 }]) await rpc("malformed", bad, "-32600:null passed 0");
  await rpc("empty batch", [], "-32600:null passed 0");
  await rpc("batch", [call(meta, 1), call({ name: "pay" }, 2)], "ran:1,denied:2 passed 1");

  const upstream: Array<string> = [];
  const handler = (g = guard, answer: (body: string) => Response = (body) => new Response(body)): ((r: Request) => Promise<Response>) =>
    g.wrapFetchHandler(async (r) => {
      const body = await r.text();
      upstream.push(`${r.method} ${["x-mandate", "x-mandate-proof", "x-mandate-session"].filter((k) => r.headers.has(k)).join()} ${body.length > 0 ? (JSON.stringify(body).includes("pay") ? "call" : "other") : "none"}`);
      return answer(body);
    });
  const send = async (name: string, body: string | null, want: string, run = handler(), headers: Record<string, string> = {}): Promise<string> => {
    upstream.length = 0;
    const r = await run(new Request("https://mcp.example/", { method: body === null ? "GET" : "POST", headers: { "x-mandate-session": "s", ...headers }, ...(body === null ? {} : { body }) }));
    o.same(`fetch ${name}`, upstream.join(";"), want);
    return r.text();
  };
  const J = JSON.stringify;
  await send("get", null, "GET  none");
  await send("get without stripping", null, "GET x-mandate-session none", handler(make({ stripMandateHeaders: false })));
  await send("not json", "{", "POST  other");
  await send("allowed", J(call(meta)), "POST  call");
  await send("allowed by header", J(call({ name: "pay" })), "POST  call", handler(), { "x-mandate": text });
  await send("allowed without stripping", J(call(meta)), "POST x-mandate-session call", handler(make({ stripMandateHeaders: false })));
  o.same("fetch denied body", (JSON.parse(await send("denied", J(call({ name: "pay" })), "")) as { result: { isError: boolean } }).result.isError, true);
  await send("other method", J({ jsonrpc: "2.0", id: 1, method: "tools/list" }), "POST  other");
  await send("batch without calls", J([{ jsonrpc: "2.0", id: 1, method: "tools/list" }]), "POST  other");
  await send("batch allowed", J([call(meta)]), "POST  call");
  await send("batch denied", J([call({ name: "pay" })]), "");
  const merged = JSON.parse(await send("batch split", J([call({ name: "pay" }, 1), { jsonrpc: "2.0", id: 2, method: "x" }, call({ name: "pay" }, 3)]), "POST  other")) as ReadonlyArray<{ id: number }>;
  o.same("fetch batch order", merged.map((x) => x.id), [1, 2, 3]);
  const single = JSON.parse(await send("batch split, one reply", J([call({ name: "pay" }, 1), { jsonrpc: "2.0", id: 2, method: "x" }]), "POST  other", handler(guard, () => Response.json({ id: 2 })))) as ReadonlyArray<{ id: number }>;
  o.same("fetch batch with one reply", single.map((x) => x.id), [1, 2]);
  const short = JSON.parse(await send("batch split, no replies", J([call({ name: "pay" }, 1), { jsonrpc: "2.0", id: 2, method: "x" }]), "POST  other", handler(guard, () => Response.json([])))) as ReadonlyArray<unknown>;
  o.same("fetch batch with no replies", short.length, 1);
  o.same("fetch batch upstream failure", await send("batch upstream failure", J([call({ name: "pay" }, 1), { jsonrpc: "2.0", id: 2, method: "x" }]), "POST  other", handler(guard, () => new Response("down", { status: 502 }))), "down");

  const ran = async (): Promise<mcp.McpToolCallResult> => ({ content: [{ type: "text", text: "ran" }] });
  o.same("handleToolCall allowed", (await guard.handleToolCall(meta, ran)).isError, undefined);
  o.same("handleToolCall denied", (await guard.handleToolCall({ name: "pay" }, ran)).isError, true);
  const tool = guard.wrapToolHandler("pay", ran);
  o.same("wrapToolHandler allowed", (await tool({}, { _meta: { mandate: proof } })).isError, undefined);
  o.same("wrapToolHandler denied", (await tool({})).isError, true);
  o.same("one-shot helper", (await mcp.verifyMcpToolCall(meta, { scopeMapper: () => TOOL, now: () => NOW, offline: OFFLINE })).ok, true);
}

export async function executorDoors(o: Oracle): Promise<void> {
  const { proof } = await setup();
  const signal = new AbortController().signal;
  const verifier = ex.createMandateVerifier({ now: () => NOW, offline: { ...OFFLINE, enforceLocalMaxUses: false } });
  const run = async (name: string, want: string, toolInput: unknown, options: ex.MandateApprovalOptions = {}, mapper: ex.MandateScopeMapper = () => TOOL): Promise<void> => {
    const events: Array<string> = [];
    const decision = await ex.createMandateApproval(mapper, verifier, { onDecision: (e) => void events.push(e.decision), ...options })({ toolName: "pay", toolInput, signal });
    o.same(`approval ${name}`, [decision, ...events], [want, want]);
  };
  await run("allowed", "approved", { _mandate: proof });
  await run("second field", "approved", { mandate: proof });
  await run("undefined first field", "approved", { _mandate: undefined, mandate: proof });
  await run("custom field", "approved", { grant: proof }, { credentialFields: ["grant"] });
  await run("missing", "denied", {});
  await run("missing asks the user", "user-approval", {}, { onMissing: "user-approval" });
  await run("tampered never asks", "denied", { _mandate: "junk" }, { onMissing: "user-approval" });
  await run("input is not an object", "denied", "x");
  await run("mapper throws", "denied", { _mandate: proof }, { onMissing: "user-approval" }, () => { throw new Error("x"); });
  await run("unmapped", "approved", {}, {}, () => null);
  await run("unmapped is denied", "denied", {}, { unmappedDecision: "denied" }, () => null);
  await run("custom extractor", "approved", {}, { extractCredential: () => ({ credential: { kind: "offline", proof }, present: true, rawSecrets: [] }) });
  o.same("strip", ex.stripCredentialFromInput({ a: 1, _mandate: 2, mandate: 3, _mandateSession: 4 }), { a: 1 } as never);
  const seen = ex.extractCredentialFromInput({ _mandate: HANDLE, _mandateSession: " s " });
  o.same("session field", [seen.credential, seen.rawSecrets], [{ kind: "online", handle: HANDLE, session: "s" }, [HANDLE]]);
  o.same("blank session field", ex.extractCredentialFromInput({ _mandate: HANDLE, _mandateSession: " " }, undefined, "f").credential, { kind: "online", handle: HANDLE, session: "f" });
  o.same("token is a secret", ex.extractCredentialFromInput({ _mandate: { token: HANDLE } }).rawSecrets, [HANDLE]);
  o.same("handle object is a secret", ex.extractCredentialFromInput({ _mandate: { handle: "short" } }).rawSecrets, ["short"]);
}

type Fetch = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
const answer = (status: number, body: unknown): Fetch => async () => Response.json(body as object, { status });

export async function railDoors(o: Oracle): Promise<void> {
  const { holder } = await setup();
  const spend = (maxCents: number, over: Partial<pay.BuildPaymentScopeInput> = {}): string => pay.buildPaymentScope({ maxCents, currency: "USD", ...over });
  const [agent, sub] = (await newKeys(2)) as [Key, Key];
  const request = rootRequest({ scopes: [spend(500)], max_depth: 2, max_uses: 3, cnf: { jwk: agent.jwk } });
  const root = await forgeRoot(holder, request);
  const link = await forgeLink(root, request, agent, { iat: NOW, exp: NOW + 100, max_depth: 1, max_uses: 2, scopes: [spend(300)], cnf: { jwk: sub.jwk } });
  const base = { rail: "agentcard", operation: "x", amountCents: 100, currency: "USD", reserveSpend: true } as const;
  const offline = (proof: unknown): pay.PaymentCredentialInput => ({ kind: "offline", proof });
  const make = (over: pay.PaymentGateOptions = {}): pay.PaymentGate => pay.createPaymentMandateGate({ now: () => NOW, offline: OFFLINE, ...over });
  const go = async (gate: pay.PaymentGate, name: string, want: string, over: Partial<pay.PaymentAuthorizeInput>): Promise<pay.PaymentAuthorizeResult> => {
    const r = await gate.authorize({ ...base, credential: offline(root), ...over });
    o.code(`gate ${name}`, r.ok ? "ok" : r.code, want);
    if (!r.ok) o.same(`gate ${name} tamper`, r.tamper, !["cap_exceeded", "exhausted", "expired", "revoked", "idempotency_conflict", "not_covered"].includes(want));
    return r;
  };
  const gate = make();
  for (const amountCents of [0, -1, 1.5, 2 ** 53]) await go(gate, `amount ${amountCents}`, "invalid_structure", { amountCents });
  await go(gate, "bad merchant", "scope_mapping_failed", { merchant: "not a ref" });
  await go(gate, "bad key", "invalid_structure", { idempotencyKey: "a b" });
  await go(gate, "bearer key", "invalid_structure", { idempotencyKey: "mnd_x" });
  await go(gate, "over the scope", "not_covered", { amountCents: 501 });
  await go(gate, "child under its cap", "ok", { credential: offline(link.proof), amountCents: 300, idempotencyKey: "k1" });
  await go(gate, "same key", "idempotency_conflict", { idempotencyKey: "k1" });
  await go(gate, "same key elsewhere", "ok", { idempotencyKey: "k1", operation: "y", amountCents: 1 });
  await go(gate, "child over its cap", "cap_exceeded", { credential: offline(link.proof), amountCents: 1 });
  const held = await go(gate, "root to its cap", "ok", { amountCents: 199 });
  await go(gate, "root over its cap", "cap_exceeded", { amountCents: 1, idempotencyKey: "k2" });
  o.same("a refusal records no key", gate.idempotencyStore.get("agentcard:x:k2"), undefined);
  if (held.ok) gate.releaseReservation(held.reservationId);
  await go(gate, "uses spent", "exhausted", { amountCents: 1 });
  await go(gate, "no reservation wanted", "ok", { amountCents: 1, reserveSpend: false });
  o.same("exhaustion returns the money", gate.stateStore.getHopSpent(await m.rootRequestDigest(request), spend(500)), 301);
  await go(gate, "expired", "expired", { credential: offline(await forgeRoot(holder, { ...request, exp: NOW })) });
  await go(make({ requirePop: true }), "pop required", "missing_pop", {});

  const url = "https://pay.example/x";
  const signed = await pay.signPaymentRequest({ method: "POST", url, body: "b" }, link.proof, sub.privateKey, { iat: NOW, jti: "j1" });
  const popInput = { kind: "http_pop", request: { method: "POST", url, headers: signed.headers, body: "b" } } as const;
  const popGate = make({ expectedRequestOrigin: "https://pay.example" });
  const popped = await go(popGate, "pop", "ok", { credential: popInput, amountCents: 1 });
  o.same("gate pop grant", popped.ok && [popped.grant.tier, popped.grant.popJti, popped.grant.depth], ["http_pop", "j1", 1]);
  await go(popGate, "pop replayed", "pop_replayed", { credential: popInput, amountCents: 1 });
  await go(make({ expectedRequestOrigin: "https://other.example" }), "pop at another origin", "pop_request_mismatch", { credential: popInput });
  await go(make(), "pop body swapped", "pop_body_mismatch", { credential: { ...popInput, body: "c" } });
  await go(make({ maxPopAgeSeconds: 5, now: () => NOW + 6 }), "pop too old", "pop_expired", { credential: popInput });

  const revoking = make();
  revoking.registerCancelHandler("agentcard", async (r) => ({ ok: r.resourceId === "c1" }));
  const r1 = await m.rootRequestDigest(request);
  for (const resourceId of ["c1", "c2"]) revoking.stateStore.registerResource({ rail: "agentcard", kind: "virtual_card", resourceId, rootId: r1, chainDigest: "c" });
  revoking.stateStore.registerResource({ rail: "crossmint", kind: "order_intent", resourceId: "c3", rootId: r1, chainDigest: "c" });
  o.same("revokeRoot cascades", (await revoking.revokeRoot(r1)).resources.map((r) => r.ok), [true, false, false]);
  o.same("revokeRoot retries what failed", (await revoking.revokeRoot(r1)).resources.length, 2);
  await go(revoking, "revoked root", "revoked", {});

  const cross = (fetch: Fetch, over: Partial<pay.CrossmintAdapterOptions> = {}): pay.CrossmintPaymentAdapter => pay.createCrossmintPaymentAdapter({ gate: make(), apiKey: "ck_staging_x", getUserJwt: () => "jwt", fetch, ...over });
  const mintBy = async (name: string, want: string, adapter: pay.CrossmintPaymentAdapter, orderIntentId = "oi_1"): Promise<void> => {
    const r = await adapter.mintCredential({ credential: offline(root), orderIntentId, amountCents: 5, currency: "USD", idempotencyKey: "k" });
    o.code(`crossmint ${name}`, r.ok ? "ok" : r.code, want);
  };
  await mintBy("ok", "ok", cross(answer(200, { id: "c", credential: {} })));
  await mintBy("already issued", "credential_already_issued", cross(answer(409, { code: "x" })));
  await mintBy("already issued by code", "credential_already_issued", cross(answer(400, { code: "ORDER_INTENT_CREDENTIAL_ALREADY_ISSUED" })));
  await mintBy("over upstream", "cap_exceeded", cross(answer(400, { code: "ORDER_INTENT_AMOUNT_EXCEEDED" })));
  await mintBy("not found", "intent_not_found", cross(answer(404, {})));
  await mintBy("path traversal", "intent_not_found", cross(answer(200, {})), "../x");
  await mintBy("upstream down", "rail_error", cross(answer(500, {})));
  await mintBy("wrong key", "rail_misconfigured", cross(answer(200, {}), { apiKey: "ck_production_x" }));
  await mintBy("empty token", "rail_misconfigured", cross(answer(200, {}), { getUserJwt: () => "" }));
  const cards = (fetch: Fetch): pay.AgentCardPaymentAdapter => pay.createAgentCardPaymentAdapter({ gate: make(), accessToken: "t", fetch });
  const issue = async (name: string, want: string, adapter: pay.AgentCardPaymentAdapter, over: Partial<pay.AgentCardIssueInput> = {}): Promise<void> => {
    const r = await adapter.issueCard({ credential: offline(root), userId: "u", amountCents: 5, idempotencyKey: "k", ...over });
    o.code(`agentcard ${name}`, r.ok ? "ok" : r.code, want);
  };
  await issue("conflict", "idempotency_conflict", cards(answer(409, {})));
  await issue("no user", "rail_misconfigured", cards(answer(200, {})), { userId: "" });
  await issue("down", "rail_error", cards(answer(500, {})));
  const missing = await cards(answer(404, {})).getCard("c1");
  o.code("agentcard read", missing.ok ? "ok" : missing.code, "card_not_found");
}

export async function cardDoors(o: Oracle): Promise<void> {
  const [holder, agent] = (await newKeys(2)) as [Key, Key];
  const scope = pay.buildPaymentScope({ maxCents: 500, currency: ["USD", "GBP"], merchant: "card:1/A", mcc: ["5411", "5812"] });
  const request = rootRequest({ scopes: [scope], max_uses: 3, max_depth: 1, cnf: { jwk: agent.jwk } });
  const proof = await forgeRoot(holder, request);
  const plain = { authorizationId: "a", amountCents: 100, currency: "USD", mcc: "5411", merchant: "card:1/A" };
  const options = { ...OFFLINE, now: () => NOW };
  const verify = async (name: string, want: string, over: Record<string, unknown> = {}, p: unknown = proof, keys: ReadonlyArray<m.P256PublicJwk> = [holder.jwk], opts: pay.CardVerifyOptions = options): Promise<void> => {
    const r = await pay.verifyCardAuthorization({ request: { ...plain, ...over } as unknown as pay.CardAuthorizationRequest, proof: p, enrolledPasskeys: keys }, opts);
    o.code(`card ${name}`, r.ok ? "ok" : r.code, want);
  };
  await verify("ok", "ok");
  await verify("at the cap", "ok", { amountCents: 500 });
  await verify("over the cap", "cap_exceeded", { amountCents: 501 });
  await verify("other currency", "currency_not_allowed", { currency: "EUR" });
  await verify("unknown currency", "currency_not_allowed", { currency: "JPY" });
  await verify("other merchant", "merchant_not_allowed", { merchant: "card:1/B" });
  await verify("no merchant", "merchant_not_allowed", { merchant: undefined });
  await verify("other category", "mcc_not_allowed", { mcc: "7995" });
  await verify("not enrolled", "root_key_not_enrolled", {}, proof, [agent.jwk]);
  await verify("no passkeys", "root_key_not_enrolled", {}, proof, []);
  await verify("no list of passkeys", "root_key_not_enrolled", {}, proof, null as never);
  await verify("same x, other y", "root_key_not_enrolled", {}, proof, [{ ...holder.jwk, y: agent.jwk.y }]);
  await verify("other x, same y", "root_key_not_enrolled", {}, proof, [{ ...holder.jwk, x: agent.jwk.x }]);
  await verify("malformed enrolled key first", "ok", {}, proof, [{ ...holder.jwk, x: "x" }, holder.jwk]);
  await verify("another relying party", "rp_id_mismatch", {}, proof, [holder.jwk], { ...options, expectedRpId: "evil.test" });
  await verify("another origin", "origin_mismatch", {}, proof, [holder.jwk], { ...options, expectedOrigin: "https://evil.test" });
  await verify("expired", "expired", {}, proof, [holder.jwk], { ...options, now: () => NOW + 3600 });
  await verify("no spend scope", "scope_unregistered", {}, await forgeRoot(holder, { ...request, scopes: ["mandate:gate:skip?gate=a&work_ref=path:a"] }));
  await verify("only other verbs", "not_covered", {}, await forgeRoot(holder, { ...request, scopes: [TOOL] }));
  const railed = await forgeRoot(holder, { ...request, scopes: [pay.buildPaymentScope({ maxCents: 500, currency: "USD", rail: "crossmint" })] });
  await verify("bound to a rail", "not_covered", {}, railed);
  await verify("on that rail", "ok", {}, railed, [holder.jwk], { ...options, rail: "crossmint" });
  await verify("on another rail", "not_covered", {}, railed, [holder.jwk], { ...options, rail: "agentcard" });
  const two = await forgeRoot(holder, { ...request, scopes: [pay.buildPaymentScope({ maxCents: 5, currency: "EUR", mcc: "1111" }), pay.buildPaymentScope({ maxCents: 50, currency: "USD" })].sort() });
  await verify("closest scope explains", "cap_exceeded", {}, two);

  const bad: ReadonlyArray<Record<string, unknown>> = [
    { authorizationId: "" }, { authorizationId: "a b" }, { authorizationId: 1 }, { amountCents: 0 }, { amountCents: 1.5 }, { amountCents: "5" }, { amountCents: 2 ** 53 }, { currency: 840 }, { mcc: "541" }, { mcc: 5411 }, { merchant: "x" }, { merchant: 1 }, { merchantName: 1 },
  ];
  for (const over of bad) await verify(`malformed ${JSON.stringify(over)}`, "invalid_authorization_request", over);
  const iso = { "3": "000000", "4": "000000000100", "7": "0101000000", "11": "000001", "18": "5411", "32": "1", "42": "A              ", "49": "840" };
  const message = async (name: string, want: string, mti: unknown, fields: unknown): Promise<void> => {
    const r = await pay.verifyCardAuthorization({ request: { mti, fields } as unknown as pay.Iso8583Message, proof, enrolledPasskeys: [holder.jwk] }, options);
    o.code(`iso ${name}`, r.ok ? "ok" : r.code, want);
    if (r.ok) o.same(`iso ${name} id`, [r.request.authorizationId, r.request.merchant], ["iso:0101000000:000001:1", "card:1/A"]);
  };
  for (const mti of ["0100", "0101", "0200", "0201"]) await message(mti, "ok", mti, iso);
  for (const mti of ["0400", "0120", ""]) await message(`mti ${mti}`, "unsupported_transaction", mti, iso);
  await message("cash", "unsupported_transaction", "0100", { ...iso, "3": "010000" });
  await message("numeric mti", "invalid_authorization_request", 100, iso);
  await message("no fields", "invalid_authorization_request", "0100", null);
  for (const n of Object.keys(iso)) {
    await message(`no DE${n}`, "invalid_authorization_request", "0100", { ...iso, [n]: undefined });
    await message(`bad DE${n}`, "invalid_authorization_request", "0100", { ...iso, [n]: "\u0000" });
  }
  await message("merchant no ref can carry", "merchant_not_allowed", "0100", { ...iso, "42": "A B" });
  for (const request of [null, "x", []]) {
    const r = await pay.verifyCardAuthorization({ request: request as unknown as pay.CardAuthorizationRequest, proof, enrolledPasskeys: [holder.jwk] }, options);
    o.code("card request of the wrong type", r.ok ? "ok" : r.code, "invalid_authorization_request");
  }

  let clock = NOW;
  const holds = pay.createLedgerSpendHoldStore({ store: m.createMemorySpendStore(), now: () => clock });
  const receiptKey = { kid: "r", privateKey: agent.privateKey };
  const authorizer = (reserve: pay.SpendHoldStore["reserve"], over: Partial<pay.CardAuthorizerOptions> = {}): pay.CardAuthorizer => pay.createCardAuthorizer({ ...options, now: () => clock, holds: { reserve }, receiptKey, holdTimeoutMs: 20, ...over });
  let rootId = "";
  const main = authorizer((r) => ((rootId = r.rootId), holds.reserve(r)), { holdTtlSeconds: 60 });
  const buy = async (name: string, want: string, id: string, over: Record<string, unknown> = {}, a = main): Promise<pay.CardAuthorizationDecision> => {
    const d = await a.authorize({ request: { ...plain, authorizationId: id, ...over } as unknown as pay.CardAuthorizationRequest, proof, enrolledPasskeys: [holder.jwk] });
    o.code(`authorize ${name}`, d.code, want);
    o.same(`authorize ${name} approved`, [d.approved, d.hold !== null, d.responseCode === "00"], Array(3).fill(want === "approved"));
    return d;
  };
  o.same("authorize hold expiry", (await buy("first", "approved", "a1")).hold, { id: "a1", expiresAt: NOW + 60, replayed: false });
  o.same("authorize retransmission", (await buy("again", "approved", "a1")).hold?.replayed, true);
  await buy("reused id", "hold_conflict", "a1", { amountCents: 99 });
  o.same("capture once", [holds.capture(rootId, "a1", 60), holds.capture(rootId, "a1", 60), holds.capture(rootId, "nope")], [true, false, false]);
  o.same("retransmission after capture", (await buy("captured", "approved", "a1")).hold?.replayed, true);
  await buy("reused captured id", "hold_conflict", "a1", { amountCents: 99 });
  await buy("too much in all", "cap_exceeded", "a2", { amountCents: 441 });
  await buy("second", "approved", "a2", { amountCents: 440 });
  o.same("release once", [holds.release(rootId, "a2"), holds.release(rootId, "a2"), holds.release(rootId, "nope")], [true, false, false]);
  await buy("released id", "hold_conflict", "a2", { amountCents: 440 });
  await buy("third", "approved", "a3", { amountCents: 1 });
  await buy("no uses left", "exhausted", "a4", { amountCents: 1 });
  clock += 60;
  await buy("lapsed hold", "hold_conflict", "a3", { amountCents: 1 });
  holds.revokeRoot(rootId);
  await buy("revoked", "revoked", "a5", { amountCents: 1 });
  await buy("revoked retransmission", "revoked", "a1");
  await buy("store throws", "hold_unavailable", "b1", {}, authorizer(() => { throw new Error("x"); }));
  await buy("store rejects", "hold_unavailable", "b1", {}, authorizer(() => Promise.reject(new Error("x"))));
  await buy("store hangs", "hold_unavailable", "b1", {}, authorizer(() => new Promise(() => undefined)));
  await buy("slow store without a limit", "approved", "b1", {}, authorizer(() => Bun.sleep(25).then(() => ({ ok: true, expiresAt: NOW, replayed: false }) as const), { holdTimeoutMs: undefined }));
  const malformed = await buy("malformed", "invalid_authorization_request", "a b");
  o.same("a malformed request gets no receipt", [malformed.receipt, malformed.statement], [null, null]);
  for (const holdTtlSeconds of [0, 1.5]) await o.throws("bad hold ttl", "TypeError", async () => authorizer(holds.reserve, { holdTtlSeconds }));
  await o.throws("bad receipt key", "TypeError", () => buy("bad key", "approved", "c", {}, authorizer(holds.reserve, { receiptKey: { kid: "r", privateKey: { ...agent.jwk, d: "x" } } })));
}

export async function labDoors(o: Oracle): Promise<void> {
  const scenarios = ["concurrent-double-spend"] as const;
  const codeOf = async (run: () => Promise<unknown>): Promise<string> => run().then(() => "ok", (e: unknown) => (e as { code?: string }).code ?? String(e));
  o.code("lab", await codeOf(() => runLab({ scenarios, seedCount: 200 })), "ok");
  o.code("lab with a broken runner", await codeOf(() => runLab({ scenarios, concurrencyDst: () => ({}) as never })), "lab_runner_invalid");
  o.code("lab with a harmless baseline", await codeOf(() => runLab({ scenarios, concurrencyDst: (i) => runMandateConcurrencyDst({ ...i, mode: "mandate-hold" }) })), "lab_scenario_failed");
}
