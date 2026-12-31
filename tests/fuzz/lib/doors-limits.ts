/** Limits, odd inputs, and shared budgets at the MCP, Executor, CLI, and payment doors. */

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runCli } from "../../../packages/core/dist/cli/main.js";
import * as m from "../../../packages/core/dist/index.js";
import * as ex from "../../../packages/executor/dist/core.js";
import * as mcp from "../../../packages/mcp/dist/index.js";
import * as pay from "../../../packages/payments/dist/index.js";
import { forgeJws, forgeLink, forgeRoot, newKeys, NOW, ORIGIN, rootRequest, RP_ID, type Key } from "./forge.js";
import type { Oracle } from "./oracle.js";

const TOOL = "mandate:tool:call?tool=pay";
const HANDLE = m.formatMandateHandle("01J00000000000000000000001", "Q".repeat(43));
const OFFLINE = { expectedRpId: RP_ID, expectedOrigin: ORIGIN, allowUnenrolledRoot: true };

type Try = (proof: unknown, now?: number) => Promise<string>;

/** Both middleware packages count offline uses. The counters must behave the same. */
const counters: Readonly<Record<string, (offline: Record<string, unknown>) => Try>> = {
  mcp: (offline) => {
    let clock = NOW;
    const guard = mcp.createMcpMandateMiddleware({ scopeMapper: () => TOOL, now: () => clock, offline: { ...OFFLINE, ...offline } });
    return async (proof, now = NOW) => {
      clock = now;
      const r = await guard.verify({ name: "pay", _meta: { mandate: proof } });
      return r.ok ? "ok" : `${r.code}${r.tamper ? " tamper" : ""}`;
    };
  },
  executor: (offline) => {
    let clock = NOW;
    const verifier = ex.createMandateVerifier({ now: () => clock, offline: { ...OFFLINE, ...offline } });
    return async (proof, now = NOW) => {
      clock = now;
      const r = await verifier.verify({ toolName: "pay", requiredScope: TOOL, extracted: ex.extractCredentialFromInput({ _mandate: proof }) });
      return r.ok ? "ok" : `${r.code}${r.tamper ? " tamper" : ""}`;
    };
  },
};

export async function offlineUseDoors(o: Oracle): Promise<void> {
  const [holder, agent, sub, ...rest] = (await newKeys(6)) as [Key, Key, Key, ...Array<Key>];
  const request = (over: Partial<m.MandateRootRequest> = {}): m.MandateRootRequest => rootRequest({ scopes: [TOOL], max_depth: 2, max_uses: 2, cnf: { jwk: agent.jwk }, ...over });
  const child = async (root: m.MandateOfflineProof, uses: number, key = sub, exp = NOW + 100) =>
    forgeLink(root, root.root.request, agent, { iat: NOW, exp, max_depth: 1, max_uses: uses, scopes: [TOOL], cnf: { jwk: key.jwk } });
  for (const [kind, make] of Object.entries(counters)) {
    const see = async (name: string, want: string, run: Promise<string>): Promise<void> => {
      const got = await run;
      o.code(`${kind} ${name}`, got.split(" ")[0]!, want.split(" ")[0]!);
      o.same(`${kind} ${name} tamper`, got, want);
    };
    // Fresh children do not multiply the root's two uses.
    const root = await forgeRoot(holder, request());
    const kids = await Promise.all([sub, ...rest].map((k) => child(root, 2, k)));
    const a = make({});
    o.same(`${kind} children share the root's uses`, (await Promise.all(kids.map((k) => a(k.proof)))).sort(), ["exhausted", "exhausted", "ok", "ok"]);
    await see("the root itself is spent too", "exhausted", a(root));
    // A middle hop's own limit binds everything below it, and a refusal charges nobody.
    const wide = await forgeRoot(holder, request({ request_id: "wide", max_uses: 3 }));
    const middle = await child(wide, 1);
    const leaf = await forgeLink(middle.proof, middle.payload, sub, { iat: NOW, exp: NOW + 100, max_depth: 0, max_uses: 1, scopes: [TOOL] });
    const b = make({});
    await see("grandchild", "ok", b(leaf.proof));
    await see("middle hop is spent", "exhausted", b(middle.proof));
    await see("root still has two", "ok", b(wide));
    await see("root still has one", "ok", b(wide));
    await see("root has none", "exhausted", b(wide));

    const c = make({ maxLocalUseEntries: 2 });
    const roots = await Promise.all([1, 2, 3].map((n) => forgeRoot(holder, request({ request_id: `r${n}`, max_uses: 5, exp: NOW + 10 * n }))));
    await see("first of two counters", "ok", c(roots[0]));
    await see("second of two counters", "ok", c(roots[1]));
    await see("no counter free", "offline_use_capacity tamper", c(roots[2]));
    await see("a held counter still counts", "ok", c(roots[0]));
    await see("a counter frees at its expiry", "ok", c(roots[2], NOW + 10));
    await see("the freed mandate is expired", "expired", c(roots[0], NOW + 10));
    await see("a clock set back does not revive it", "expired", c(roots[0], NOW + 9));
    await see("a mandate still live after pruning", "ok", c(roots[1], NOW + 9));
    await see("two hops need two counters", "offline_use_capacity tamper", make({ maxLocalUseEntries: 1 })(middle.proof));
    await see("two hops in two counters", "ok", make({ maxLocalUseEntries: 2 })(middle.proof));
    // Only the configured passkeys may sign a root, and a refused one takes no counter.
    const { credentialId } = root.root.webauthn;
    const keyed = make({ enrolledRootKeys: [agent.jwk, holder.jwk], maxLocalUseEntries: 1 });
    await see("a root from another passkey", "root_key_not_enrolled tamper", keyed(await forgeRoot(sub, request())));
    await see("an enrolled root", "ok", keyed(root));
    for (const [name, enrolledRootKeys] of Object.entries({
      "no keys": [], "same x, other y": [{ ...holder.jwk, y: agent.jwk.y }], "other x, same y": [{ ...holder.jwk, x: agent.jwk.x }], "malformed key": [null], "not a list": "any", "null": null, "failed lookup": () => { throw new Error("down"); },
    })) await see(name, "root_key_not_enrolled tamper", make({ enrolledRootKeys })(root));
    await see("a malformed key beside the right one", "ok", make({ enrolledRootKeys: [null, holder.jwk] })(root));
    await see("a lookup by credential", "ok", make({ enrolledRootKeys: async (r: { credentialId: string }) => (r.credentialId === credentialId ? [holder.jwk] : []) })(root));
    await see("a limit that is not a number", "offline_use_capacity tamper", make({ maxLocalUseEntries: Number.NaN })(root));
  }
}

export async function credentialDoors(o: Oracle): Promise<void> {
  const [holder] = (await newKeys(1)) as [Key];
  const proof = await forgeRoot(holder, rootRequest({ scopes: [TOOL] }));
  const encode = (text: string): string => m.base64UrlEncode(m.utf8Encode(text));
  const padded = (size: number): string => {
    const text = JSON.stringify({ version: "mandate-proof@1", pad: "" });
    return text.replace('"pad":""', `"pad":"${"a".repeat(size - text.length)}"`);
  };
  for (const [kind, parse, limit] of [["mcp", mcp.parseMcpCredential, mcp.MAX_CREDENTIAL_STRING_BYTES], ["executor", ex.parseMandateCredential, ex.MAX_CREDENTIAL_STRING_BYTES]] as const) {
    const kindOf = (raw: unknown, session?: string): string => {
      const c = parse(raw, session);
      return c === null ? "null" : c.kind === "online" ? `online ${c.session ?? "-"}` : "offline";
    };
    const table: ReadonlyArray<readonly [name: string, raw: unknown, want: string, session?: string]> = [
      ["longest text", padded(limit), "offline"], ["text over the limit", padded(limit + 1), "null"], ["empty", "", "null"], ["blank", "  ", "null"], ["null", null, "null"], ["undefined", undefined, "null"], ["array", [proof], "null"],
      ["encoded json text holding a handle", encode(JSON.stringify(HANDLE)), "null"], ["encoded leading space", encode(` ${JSON.stringify(proof)}`), "offline"], ["encoded broken json", encode("{"), "null"], ["not base64url", "a+b", "null"], ["encoded bytes that are not text", "e_8", "null"],
      ["undefined proof beside a handle", { proof: undefined, handle: HANDLE }, "online -"], ["handle", HANDLE, "online -"], ["handle with a fallback session", HANDLE, "online f", "f"],
      ["own session", { handle: HANDLE, session: " s " }, "online s", "f"], ["numeric session", { handle: HANDLE, session: 5 }, "online f", "f"], ["blank session", { handle: HANDLE, session: " " }, "online f", "f"], ["handle in json", JSON.stringify({ handle: HANDLE }), "online f", "f"],
    ];
    for (const [name, raw, want, session] of table) o.same(`${kind} credential, ${name}`, kindOf(raw, session), want);
  }
  const secrets = (raw: unknown): ReadonlyArray<ReadonlyArray<string>> => [ex.extractCredentialFromInput({ _mandate: raw }).rawSecrets, mcp.extractMcpMandateCredential({ name: "x", _meta: { mandate: raw } }).rawSecrets];
  for (const [raw, want] of [["hello", []], [" ", []], [HANDLE, [HANDLE]], [{ token: "plain" }, []], [{ token: HANDLE }, [HANDLE]], [{ handle: " " }, []], [{ handle: " short " }, ["short"]], [{ handle: 5, token: 5 }, []], [[HANDLE], []]] as const) o.same(`secrets in ${JSON.stringify(raw)}`, secrets(raw), [want, want]);

  const viaHeader = mcp.extractMcpMandateCredential({ name: "x" }, { meta: { mandate: undefined }, headers: { "x-mandate": HANDLE } });
  o.same("an undefined context credential falls through to the header", viaHeader.credential?.kind, "online");
  o.same("no input", [null, undefined, 5].map((v) => ex.extractCredentialFromInput(v).present), [false, false, false]);
  o.same("inherited field", ex.extractCredentialFromInput(Object.create({ _mandate: proof }) as object).present, false);
  o.same("header lookup", [mcp.readHeader({ "x-mandate": undefined, "X-Mandate": "b" }, "x-mandate"), mcp.readHeader({ "x-mandate": [] }, "x-mandate"), mcp.readHeader(undefined, "x"), mcp.readHeader(new Headers(), "x")], ["b", undefined, undefined, undefined]);
}

export async function middlewareDoors(o: Oracle): Promise<void> {
  const [holder] = (await newKeys(1)) as [Key];
  const proof = await forgeRoot(holder, rootRequest({ scopes: [TOOL] }));
  const guard = mcp.createMcpMandateMiddleware({ scopeMapper: () => TOOL, now: () => NOW, offline: { ...OFFLINE, enforceLocalMaxUses: false }, allowArgumentFallback: true });
  const none = await guard.verify({ name: "pay" });
  o.code("fallback with no arguments", none.ok ? "ok" : none.code, "missing_mandate");
  const odd = await guard.verify({ name: 5 });
  o.same("a tool name that is not text is not echoed", odd.ok ? "ok" : odd.required.tool, "");
  o.same("a batch of notifications has no reply", await guard.handleJsonRpc([{ jsonrpc: "2.0", method: "a" }, { jsonrpc: "2.0", method: "b" }], async () => null), null);

  const seen: Array<string> = [];
  const wrap = (body: string, status = 200) => guard.wrapFetchHandler(async (r) => (seen.push(`${r.method}:${await r.text()}`), new Response(body, { status })));
  const send = async (name: string, body: unknown, wantUpstream: ReadonlyArray<string>, wantBody: string, method = "POST"): Promise<void> => {
    seen.length = 0;
    const text = typeof body === "string" ? body : JSON.stringify(body);
    const res = await wrap("plain text")(new Request("https://mcp.example/", { method, body: text }));
    o.same(`fetch ${name}`, [seen, await res.text()], [wantUpstream, wantBody]);
  };
  const call = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "pay", _meta: { mandate: proof } } };
  const list = { jsonrpc: "2.0", id: 2, method: "tools/list" };
  await send("an object that is not json-rpc", { a: 1 }, ['POST:{"a":1}'], "plain text");
  await send("a json number", "5", ["POST:5"], "plain text");
  await send("a batch of junk", [null, 5], ["POST:[null,5]"], "plain text");
  await send("an allowed batch keeps its bytes", ` ${JSON.stringify([null, call, list])}`, [`POST: ${JSON.stringify([null, call, list])}`], "plain text");
  await send("a body on another method is dropped", { ...call, params: { name: "pay" } }, ["PUT:"], "plain text", "PUT");

  const verifier = ex.createMandateVerifier({ now: () => NOW, offline: { ...OFFLINE, enforceLocalMaxUses: false } });
  const signal = new AbortController().signal;
  const sessions: Array<string> = [];
  const online = ex.createMandateVerifier({ online: { authority: { use: async ({ session }) => (sessions.push(session), { _tag: "refused", code: "revoked" }) } } });
  for (const session of ["fixed", () => "from call", () => undefined, undefined]) await ex.createMandateApproval(() => TOOL, online, { session })({ toolName: "pay", toolInput: { _mandate: HANDLE }, signal });
  o.same("approval sessions", sessions, ["fixed", "from call", "executor:default", "executor:default"]);

  const picker = ex.createMandatePolicyPicker(() => TOOL, verifier, { filter: (_op: unknown, name) => name === "pay" });
  o.same("policy filter", [typeof picker({}, "pay"), typeof picker({}, "other"), typeof ex.createMandatePolicyPicker(() => TOOL, verifier)({}, "other")], ["function", "undefined", "function"]);
  const calls: Array<string> = [];
  const handler = (scope: string | null) => ex.guardMandateHandler("pay", async (_ctx: { signal?: AbortSignal }, _input: unknown, grant) => (calls.push(grant?.tier ?? "none"), 7), () => scope, verifier);
  const results = [await handler(TOOL)({}, { _mandate: proof }), await handler(TOOL)({}, {}), await handler(null)({}, {})];
  o.same("guarded handler", [results.map((r) => (r.ok ? `${r.value} ${r.mandate?.tier ?? "none"}` : r.code)), calls], [["7 offline", "missing_mandate", "7 none"], ["offline", "none"]]);
  const thrown = await ex.guardMandateHandler("pay", async () => 7, () => { throw new Error("x"); }, verifier)({}, {});
  o.code("guarded handler mapper throws", thrown.ok ? "ok" : thrown.code, "scope_mapping_failed");

  // Options that name an online tier without an authority must refuse, and a sign URL builder may decline.
  const kinds = [mcp.createMcpMandateMiddleware({ scopeMapper: () => TOOL, online: {}, signUrl: () => null }).verify({ name: "pay", _meta: { mandate: HANDLE } }), ex.createMandateVerifier({ online: {}, signUrl: () => null }).verify({ toolName: "pay", requiredScope: TOOL, extracted: ex.extractCredentialFromInput({ _mandate: HANDLE }) })];
  for (const r of await Promise.all(kinds)) o.code("online tier without an authority", r.ok ? "ok" : r.code, "authority_error");
  const declined = [await mcp.createMcpMandateMiddleware({ scopeMapper: () => TOOL, signUrl: () => null }).verify({ name: "pay" }), await ex.createMandateVerifier({ signUrl: () => null }).verify({ toolName: "pay", requiredScope: TOOL, extracted: ex.extractCredentialFromInput({}) })];
  for (const r of declined) o.same("sign url declined", r.ok ? "ok" : [r.code, r.required.sign_url], ["missing_mandate", null]);

  const client = { baseUrl: "https://authority.example", fetch: (async () => Response.json({ _tag: "granted", scope: TOOL })) as unknown as typeof fetch };
  const viaClient = [await mcp.createMcpMandateMiddleware({ scopeMapper: () => TOOL, online: { client } }).verify({ name: "pay", _meta: { mandate: HANDLE } }), await ex.createMandateVerifier({ online: { client } }).verify({ toolName: "pay", requiredScope: TOOL, extracted: ex.extractCredentialFromInput({ _mandate: HANDLE }) })];
  o.same("the built-in client is used", viaClient.map((r) => (r.ok ? "ok" : r.code)), ["ok", "ok"]);

  // Only an unknown key is worth a second fetch of the key set.
  const grant = { _tag: "granted", id: "01J00000000000000000000001", use_id: "01J00000000000000000000001", root_id: "01J00000000000000000000001", scope: TOOL, chain_digest: "a".repeat(43), attestation: "", used_at: NOW } as const;
  const { use_id, root_id, scope, chain_digest } = grant;
  const attestation = await forgeJws(holder, { alg: "ES256", kid: "k", typ: "mandate-use+jws" }, { use_id, mandate_id: grant.id, root_id, scope, chain_digest, iat: NOW });
  const [other] = (await newKeys(1)) as [Key];
  for (const [name, jwk, want, fetches] of [["bad signature", other.jwk, "bad_signature", 1], ["unknown key", null, "unknown_key", 2]] as const) {
    let count = 0;
    const authority = { use: async () => ({ ...grant, attestation }), jwks: async () => ((count += 1), { keys: jwk === null ? [] : [{ ...jwk, kid: "k" }] }) };
    const options = { online: { authority, verifyStamp: { enabled: true } } };
    const runs = [
      () => mcp.createMcpMandateMiddleware({ scopeMapper: () => TOOL, ...options }).verify({ name: "pay", _meta: { mandate: HANDLE } }),
      () => ex.createMandateVerifier(options).verify({ toolName: "pay", requiredScope: TOOL, extracted: ex.extractCredentialFromInput({ _mandate: HANDLE }) }),
    ];
    for (const run of runs) {
      count = 0;
      const r = await run();
      o.same(`${name} fetches`, [r.ok ? "ok" : r.code, count], [want, fetches]);
    }
  }
}

export async function paymentLimitDoors(o: Oracle): Promise<void> {
  const [holder, receipt] = (await newKeys(2)) as [Key, Key];
  const spend = (maxCents: number, currency: pay.PaymentCurrency = "USD"): string => pay.buildPaymentScope({ maxCents, currency });
  const proofOf = (scopes: ReadonlyArray<string>): Promise<m.MandateOfflineProof> => forgeRoot(holder, rootRequest({ scopes, max_uses: 9 }));
  const request = { authorizationId: "a", amountCents: 100, currency: "USD", mcc: "5411" } as const;
  const options = { ...OFFLINE, now: () => NOW };
  const card = async (proof: unknown, over: Partial<pay.CardAuthorizationRequest> = {}) => pay.verifyCardAuthorization({ request: { ...request, ...over }, proof, enrolledPasskeys: [holder.jwk] }, options);
  const why = async (scopes: ReadonlyArray<string>): Promise<string> => { const r = await card(await proofOf(scopes)); return r.ok ? "ok" : r.code; };
  o.code("a scope of another verb is not the closest", await why([TOOL, spend(50)]), "cap_exceeded");
  // Each scope misses once. The first one in the mandate explains the decline.
  o.code("a tie goes to the first scope", await why([spend(100, "EUR"), spend(99)]), "currency_not_allowed");
  o.code("a tie the other way round", await why([spend(99), spend(100, "EUR")]), "cap_exceeded");
  const grocer = (maxCents: number): string => pay.buildPaymentScope({ maxCents, currency: "USD", mcc: "5411" });
  o.code("a second matching scope is too small", await why([spend(500), grocer(99)]), "cap_exceeded");
  const tied = await card(await proofOf([spend(100), grocer(100)].reverse()));
  o.same("equal limits name the first scope", tied.ok && tied.coveredBy, [spend(100), grocer(100)].sort()[0]);
  const blank = await card(await proofOf([spend(100)]), { merchantName: "\u0000" });
  o.same("a name with nothing left is dropped", blank.ok && Object.hasOwn(blank.request, "merchantName"), false);
  const named = await card(await proofOf([spend(100)]), { merchantName: `<Bob's>\u202e ${"x".repeat(60)}` });
  o.same("a name is cleaned and cut", named.ok && named.request.merchantName, `Bob's ${"x".repeat(34)}`);

  const holds = pay.createMemorySpendHoldStore();
  let reserves = 0;
  const make = (over: Partial<pay.CardAuthorizerOptions> = {}): pay.CardAuthorizer => pay.createCardAuthorizer({ ...options, holds: { ...holds, reserve: (r) => ((reserves += 1), holds.reserve(r)) }, receiptKey: { kid: "r", privateKey: receipt.privateKey }, holdTtlSeconds: 1, ...over });
  const proof = await proofOf([spend(100)]);
  const run = async (authorizer: pay.CardAuthorizer, id: string, over: Partial<pay.CardAuthorizationRequest> = {}) => authorizer.authorize({ request: { ...request, authorizationId: id, ...over }, proof, enrolledPasskeys: [holder.jwk] });
  const approved = await run(make(), "a1");
  const refused = await run(make(), "a2", { currency: "EUR" });
  const bound = async (d: pay.CardAuthorizationDecision): Promise<unknown> => {
    const r = await pay.verifyCardReceipt(d.receipt, receipt.jwk);
    return r.ok ? [Object.values(r.receipt).includes(undefined as never) || !Object.hasOwn(r.receipt, "covered_by"), r.receipt.code, r.receipt.root_id === null, r.receipt.chain_digest === null, r.receipt.covered_by, r.receipt.hold_expires_at] : r.code;
  };
  o.same("receipts name the mandate only when it held", [await bound(approved), await bound(refused)], [[false, "approved", false, false, spend(100), NOW + 1], [false, "currency_not_allowed", true, true, null, null]]);
  reserves = 0;
  await o.throws("unusable receipt key", "TypeError", () => run(make({ receiptKey: { kid: "r", privateKey: { ...receipt.jwk, d: "A".repeat(43) } } }), "a3"));
  o.same("no money is held under an unusable key", reserves, 0);
  const store = pay.createLedgerSpendHoldStore({ store: m.createMemorySpendStore(), now: () => NOW });
  const hop = { hopId: "h", scopeKey: "s", capCents: 10, maxUses: 5 };
  const hold = { holdId: "x", rootId: "h", chainDigest: "c", scope: "s", amountCents: 5, currency: "USD", hops: [hop], now: NOW, expiresAt: NOW + 5 } as const;
  o.same("release after capture", [store.reserve(hold).ok, store.capture("h", "x"), store.release("h", "x")], [true, true, false]);
  await o.throws("a hold id the ledger cannot store", "Error", async () => store.reserve({ ...hold, holdId: "a b" }));

  const state = pay.createMemoryPaymentStateStore();
  o.same("incrementUse", [state.incrementUse("h", 2), state.incrementUse("h", 2), state.incrementUse("h", 2)], [true, true, false]);
  for (const rootId of ["r1", "r2"]) state.registerResource({ rail: "agentcard", kind: "virtual_card", resourceId: `c-${rootId}`, rootId, chainDigest: "c" });
  o.same("resources belong to one root", state.listActiveResources("r1").map((r) => r.resourceId), ["c-r1"]);
  const keys = pay.createMemoryIdempotencyStore(() => NOW);
  const claim = { key: "k", rail: "agentcard", operation: "x", amountCents: 1, currency: "USD", rootId: "r", chainDigest: "c" } as const;
  keys.markIssued("none");
  keys.markFailedPreIssuance("none", "x");
  keys.markUncertain("none", "x");
  o.same("idempotency store", [keys.get("none") ?? null, keys.claimPending(claim).ok, keys.claimPending(claim).ok, keys.get("k")?.status], [null, true, false, "pending"]);

  // A store whose claim loses a race after its read: the money goes back.
  const racing = pay.createPaymentMandateGate({ now: () => NOW, offline: OFFLINE, idempotencyStore: { ...keys, get: () => undefined, claimPending: () => ({ ok: false, existing: keys.get("k")! }) } });
  const lost = await racing.authorize({ rail: "agentcard", operation: "x", amountCents: 100, currency: "USD", reserveSpend: true, idempotencyKey: "k", credential: { kind: "offline", proof } });
  o.code("a claim lost to another request", lost.ok ? "ok" : lost.code, "idempotency_conflict");
  o.same("a lost claim returns the money", racing.stateStore.getHopSpent(await m.rootRequestDigest(proof.root.request), spend(100)), 0);
  const empty = await pay.createPaymentMandateGate({ online: {} }).authorize({ rail: "agentcard", operation: "x", amountCents: 1, currency: "USD", reserveSpend: true, credential: { kind: "online", handle: HANDLE, session: "s" } });
  o.code("gate online tier without an authority", empty.ok ? "ok" : empty.code, "authority_error");
}

export async function execLimitDoors(o: Oracle): Promise<void> {
  const scratch = join(process.cwd(), "data/scratch/fuzz");
  mkdirSync(scratch, { recursive: true });
  const dir = mkdtempSync(join(scratch, "exec-limits-"));
  try {
    const [holder] = (await newKeys(1)) as [Key];
    const proof = join(dir, "proof.json");
    writeFileSync(proof, JSON.stringify(await forgeRoot(holder, rootRequest({ scopes: [TOOL] }))));
    const run = async (args: ReadonlyArray<string>): Promise<string> => {
      const lines: Array<string> = [];
      const exit = await runCli(["exec", ...args], { stdout: (l) => void lines.push(l), stderr: (l) => void lines.push(l), env: {} });
      return `${exit} ${/"code": "([a-z0-9_]+)"/.exec(lines.join("\n"))?.[1] ?? (lines.length === 0 ? "ran" : "usage")}`;
    };
    const base = ["--proof", proof, "--now", String(NOW), "--json"];
    o.same("exec with an unknown flag", await run(["--nope", "--", "true"]), "2 usage");
    o.same("exec under a verb with no command pin", await run([...base, "--scope", TOOL, "--", "true"]), "0 ran");
    o.same("exec passes on the exit code", await run([...base, "--scope", TOOL, "--", "false"]), "1 ran");
    o.same("exec under an unknown verb", await run([...base, "--scope", "mandate:nope:nope", "--", "true"]), "1 not_covered");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
