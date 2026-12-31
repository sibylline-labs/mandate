/** The payment gate over an online Authority, and holds that land after their deadline. */

import * as m from "../../../packages/core/dist/index.js";
import * as pay from "../../../packages/payments/dist/index.js";
import { sqliteStorage } from "../../support/sqlite-storage.js";
import { forgeJws, forgeRoot, newKeys, NOW, ORIGIN, rootRequest, RP_ID, type Key } from "./forge.js";
import type { Oracle } from "./oracle.js";

const HANDLE = m.formatMandateHandle("01J00000000000000000000001", "Q".repeat(43));
const ulid = (n: number): string => `01J${String(n).padStart(23, "0")}`;
const spend = (maxCents: number, over: Partial<pay.BuildPaymentScopeInput> = {}): string => pay.buildPaymentScope({ maxCents, currency: "USD", ...over });

type Claims = m.MandateNodeClaims;

/** An unbroken line of nodes, root first, one per cap. */
async function lineOf(caps: ReadonlyArray<number>): Promise<Array<Claims>> {
  const line: Array<Claims> = [];
  for (const [i, cap] of caps.entries()) {
    const above = line.at(-1);
    line.push({
      id: ulid(i + 1), root_id: ulid(1), iat: NOW, exp: NOW + 1000, max_depth: 9 - i, max_uses: 9, scopes: [spend(cap)], principal: { _tag: "member", member_id: "m" }, holder_session: null,
      parent: above === undefined ? null : { id: above.id, digest: await m.mandateNodeDigest(above) },
    });
  }
  return line;
}

export async function onlineGateDoors(o: Oracle): Promise<void> {
  const [issuer, other] = (await newKeys(2)) as [Key, Key];
  const line = await lineOf([500, 300, 400]);
  const digest = async (nodes: ReadonlyArray<Claims>): Promise<string> => m.mandateChainDigest(await Promise.all(nodes.map((n) => m.mandateNodeDigest(n))));
  const grantFor = async (nodes: ReadonlyArray<Claims>, over: Partial<m.MandateUseGranted> = {}): Promise<m.MandateUseGranted> => {
    const leaf = nodes.at(-1)!;
    const shared = { use_id: ulid(9), root_id: nodes[0]!.id, scope: leaf.scopes[0]!, chain_digest: await digest(nodes) };
    const attestation = await forgeJws(issuer, { alg: "ES256", kid: "k", typ: "mandate-use+jws" }, { ...shared, mandate_id: leaf.id, iat: NOW, iss: "https://a.test", org_id: "org_1" });
    return { _tag: "granted", id: leaf.id, ...shared, attestation, used_at: NOW, ...over };
  };
  let uses = 0;
  type Use = () => unknown;
  const gateOf = (use: Use, readLeaf?: () => unknown, online: Record<string, unknown> = {}, authority: Record<string, unknown> = {}): pay.PaymentGate =>
    pay.createPaymentMandateGate({ now: () => NOW, online: { authority: { use: async () => ((uses += 1), use() as m.MandateUseResult), ...(readLeaf === undefined ? {} : { readLeaf: async () => readLeaf() }), ...authority }, ...online } });
  const go = async (gate: pay.PaymentGate, name: string, want: string, wantUses: number, over: Partial<pay.PaymentAuthorizeInput> & { line?: unknown } = {}): Promise<pay.PaymentAuthorizeResult> => {
    uses = 0;
    const { line: nodes, ...rest } = over;
    const credential = { kind: "online", handle: HANDLE, session: "s", ...(nodes === undefined ? {} : { line: nodes as ReadonlyArray<Claims> }) } as const;
    const r = await gate.authorize({ rail: "agentcard", operation: "x", amountCents: 100, currency: "USD", reserveSpend: true, credential, ...rest });
    o.code(`online ${name}`, r.ok ? "ok" : r.code, want);
    o.same(`online ${name} spent uses`, uses, wantUses);
    return r;
  };

  const full = await grantFor(line);
  const gate = gateOf(() => full);
  const first = await go(gate, "line of three", "ok", 1, { line, amountCents: 300, idempotencyKey: "k1" });
  o.same("online grant", first.ok && [first.grant.depth, first.grant.rootId, first.grant.mandateId, first.grant.chainDigest], [2, ulid(1), ulid(3), full.chain_digest]);
  await go(gate, "middle hop is full", "cap_exceeded", 0, { line, amountCents: 1 });
  await go(gate, "full, but nothing is reserved", "ok", 1, { line, amountCents: 1, reserveSpend: false });
  await go(gate, "same key", "idempotency_conflict", 0, { line, amountCents: 1, reserveSpend: false, idempotencyKey: "k1" });
  await go(gate, "over one hop's scope", "not_covered", 0, { line, amountCents: 301 });
  await gate.revokeRoot(ulid(1));
  await go(gate, "revoked root", "revoked", 0, { line, amountCents: 1 });
const racing = gateOf(() => full);
  const twice = await Promise.all([1, 2].map(() => racing.authorize({ rail: "agentcard", operation: "x", amountCents: 1, currency: "USD", reserveSpend: true, idempotencyKey: "k", credential: { kind: "online", handle: HANDLE, session: "s", line } })));
  o.same("one key, two at once", twice.map((r) => (r.ok ? "ok" : r.code)).sort(), ["idempotency_conflict", "ok"]);

  const [root, middle, leaf] = line as [Claims, Claims, Claims];
  const broken: Readonly<Record<string, unknown>> = {
    "not a list": {}, "empty": [], "null node": [null], "too long": Array(m.MANDATE_MAX_DEPTH + 2).fill(root), "bad id": [{ ...root, id: "x", root_id: "x" }], "bad scopes": [{ ...root, scopes: [] }], "starts below the root": [middle, leaf], "skips a hop": [root, leaf],
    "root with a parent": [{ ...root, parent: middle.parent }], "another root id": [{ ...root, root_id: ulid(5) }], "child of another root id": [root, { ...middle, root_id: ulid(5) }], "wrong parent id": [root, { ...middle, parent: { ...middle.parent!, id: ulid(5) } }], "raised cap in the middle": [root, { ...middle, scopes: [spend(500)] }, leaf], "child without a parent": [root, { ...middle, parent: null }],
  };
  for (const [name, nodes] of Object.entries(broken)) await go(gateOf(() => full), `line: ${name}`, "chain_link_broken", 0, { line: nodes });
  await go(gateOf(() => full), "line of the parent only", "chain_link_broken", 1, { line: [root, middle] });
  await go(gateOf(() => full), "raised cap at the leaf", "chain_link_broken", 1, { line: [root, middle, { ...leaf, scopes: [spend(401)] }] });
  await go(gateOf(() => ({ ...full, root_id: ulid(5) })), "grant for another root", "chain_link_broken", 1, { line });
  await go(gateOf(() => ({ ...full, id: ulid(5) })), "grant for another leaf", "chain_link_broken", 1, { line });
  for (const [hops, want, spent] of [[m.MANDATE_MAX_DEPTH + 1, "ok", 1], [m.MANDATE_MAX_DEPTH + 2, "chain_link_broken", 0]] as const) {
    const nodes = await lineOf(Array<number>(hops).fill(500));
    const granted = await grantFor(nodes);
    await go(gateOf(() => granted), `line of ${hops}`, want, spent, { line: nodes });
  }
  const lowered = gateOf(() => full);
  lowered.registerRootCap(root.id, root.scopes[0]!, 50);
  await go(lowered, "operator's cap on the signed scope itself", "cap_exceeded", 0, { line, amountCents: 51 });

  const rootOnly = await grantFor([root]);
  const raised = gateOf(() => rootOnly);
  raised.registerRootCap(root.id, root.scopes[0]!, 900);
  await go(raised, "operator's higher cap", "ok", 1, { line: [root], amountCents: 300 });
  await go(raised, "a higher cap does not raise the signed one", "cap_exceeded", 0, { line: [root], amountCents: 201 });
  const client = { baseUrl: "https://authority.example", fetch: (async () => Response.json(rootOnly)) as unknown as typeof fetch };
  const viaClient = await pay.createPaymentMandateGate({ now: () => NOW, online: { client } }).authorize({ rail: "agentcard", operation: "x", amountCents: 1, currency: "USD", reserveSpend: true, credential: { kind: "online", handle: HANDLE, session: "s", line: [root] } });
  o.code("online through the built-in client", viaClient.ok ? "ok" : viaClient.code, "ok");

  // A payment without a key waits for nobody, even when another one never finishes. A queue would give up after 5s.
  let calls = 0;
  const stuck = gateOf(() => ((calls += 1) === 1 ? new Promise(() => undefined) : full));
  const credential = { kind: "online", handle: HANDLE, session: "s", line } as const;
  const pay1 = { rail: "agentcard", operation: "x", amountCents: 1, currency: "USD", reserveSpend: true, credential } as const;
  // Either call may reach the Authority first and be the one that never returns.
  o.same("payments without a key do not queue", await Promise.race([...[1, 2].map(() => stuck.authorize(pay1).then((r) => r.ok)), Bun.sleep(4_500).then(() => "blocked")]), true);

  await go(gateOf(() => full), "no line and no reader", "line_unverified", 0);
  const rootGrant = await grantFor([root]);
  const view = (claims: unknown, over: Record<string, unknown> = {}): (() => unknown) => () => ({ claims, ...over });
  await go(gateOf(() => rootGrant, view(root)), "root by reading", "ok", 1);
  await go(gateOf(() => rootGrant, view(root)), "root by reading, over its cap", "not_covered", 0, { amountCents: 501 });
  await go(gateOf(() => rootGrant, view(root, { revoked: true })), "revoked by reading", "revoked", 0);
  const childGrant = await grantFor([root, middle]);
  await go(gateOf(() => childGrant, view(middle)), "child of an unknown root", "line_unverified", 0);
  const known = gateOf(() => childGrant, view(middle));
  known.registerRootCap(ulid(1), spend(350));
  await go(known, "child of a registered root", "ok", 1, { amountCents: 200 });
  await go(known, "registered root counts it", "cap_exceeded", 0, { amountCents: 151 });
  const deep = gateOf(() => full, view(leaf));
  deep.registerRootCap(ulid(1), spend(500));
  await go(deep, "grandchild by reading", "line_unverified", 0);
  const orphan = gateOf(() => childGrant, view({ ...middle, parent: null }));
  orphan.registerRootCap(ulid(1), spend(500));
  await go(orphan, "child without a parent, by reading", "line_unverified", 0);
  const small = gateOf(() => rootGrant, view(root));
  small.registerRootCap(ulid(1), spend(400), 50);
  await go(small, "operator's lower cap", "cap_exceeded", 0, { amountCents: 51 });
  await go(small, "at the operator's lower cap", "ok", 1, { amountCents: 50 });
  const elsewhere = gateOf(() => rootGrant, view(root));
  elsewhere.registerRootCap(ulid(1), spend(400, { currency: "EUR" }));
  await go(elsewhere, "registered cap that does not cover", "not_covered", 0);
  const several = gateOf(() => rootGrant, view(root));
  for (const scope of [spend(400), spend(60, { mcc: "5411" }), spend(1, { currency: "EUR" })]) several.registerRootCap(ulid(1), scope);
  await go(several, "every registered cap counts", "cap_exceeded", 0, { amountCents: 61 });
  await go(several, "within every registered cap", "ok", 1, { amountCents: 60 });
  for (const [name, args] of Object.entries({ "another verb": ["mandate:tool:call?tool=a"], "another verb and a cap": ["mandate:tool:call?tool=a", 5], "half a cent": [spend(5), 1.5], "a negative cap": [spend(5), -1] })) await o.throws(`registerRootCap with ${name}`, "TypeError", async () => small.registerRootCap(ulid(1), ...(args as [string, number?])));
  small.registerRootCap(ulid(1), spend(5), 0);
  for (const [name, node] of Object.entries({ "nothing": null, "text": "x", "no claims": {}, "bad id": { claims: { ...root, id: "x" } }, "bad root id": { claims: { ...root, root_id: "x" } }, "bad scopes": { claims: { ...root, scopes: "x" } } })) await go(gateOf(() => rootGrant, () => node), `reader returns ${name}`, "authority_error", 0);
  const failing = (error: unknown): pay.PaymentGate => gateOf(() => rootGrant, () => { throw error; });
  for (const status of [404, 405, 501]) await go(failing({ status }), `reader answers ${status}`, "line_unverified", 0);
  for (const [name, error] of Object.entries({ "500": { status: 500 }, "an error": new Error("x"), "null": null })) await go(failing(error), `reader fails with ${name}`, "authority_error", 0);

  const by = (use: Use, online: Record<string, unknown> = {}, authority: Record<string, unknown> = {}): pay.PaymentGate => gateOf(use, view(root), online, authority);
  await go(by(() => ({ _tag: "refused", code: "exhausted" })), "authority refuses", "exhausted", 1);
  const unknown = await go(by(() => ({ _tag: "refused", code: "unknown_mandate" })), "unknown handle", "unknown_mandate", 1);
  o.same("an unknown handle is tampering", !unknown.ok && unknown.tamper, true);
  await go(by(() => { throw new Error("x"); }), "authority down", "authority_error", 1);
  const keys = { keys: [{ ...issuer.jwk, kid: "k" }] };
  let fetches = 0;
  const jwks = (sets: ReadonlyArray<unknown>) => ({ jwks: async () => { const set = sets[Math.min(fetches, sets.length - 1)]; fetches += 1; return set; } });
  const stamped = async (name: string, want: string, verifyStamp: Record<string, unknown>, sets: ReadonlyArray<unknown> | null, wantFetches: number, use: Use = () => rootGrant, times = 1): Promise<void> => {
    fetches = 0;
    const g = by(use, { verifyStamp: { enabled: true, ...verifyStamp } }, sets === null ? {} : jwks(sets));
    for (let i = 0; i < times; i += 1) await go(g, name, want, 1, { amountCents: 1 });
    o.same(`online ${name} key fetches`, fetches, wantFetches);
  };
  await stamped("stamp", "ok", { expectedOrgId: "org_1", expectedIssuer: "https://a.test" }, [keys], 1, undefined, 3);
  await stamped("stamp after rotation", "ok", {}, [{ keys: [] }, keys], 2);
  await stamped("stamp of an unknown key", "unknown_key", {}, [{ keys: [] }], 2);
  await stamped("stamp by another key", "bad_signature", {}, [{ keys: [{ ...other.jwk, kid: "k" }] }, keys], 1);
  await stamped("stamp against pinned keys", "ok", { jwks: keys }, [{ keys: [] }], 0);
  await stamped("pinned keys are not refreshed", "unknown_key", { jwks: { keys: [] } }, [keys], 0);
  await stamped("stamp with no key source", "jwks_unavailable", {}, null, 0);
  await stamped("stamp of another scope", "stamp_mismatch", {}, [keys], 1, () => ({ ...rootGrant, scope: spend(499) }));
  await stamped("stamp of another org", "stamp_mismatch", { expectedOrgId: "org_2" }, [keys], 1);
  await stamped("stamp of another issuer", "stamp_mismatch", { expectedIssuer: "https://b.test" }, [keys], 1);
  await stamped("stamp checks off", "ok", { enabled: false }, [keys], 0, () => ({ ...rootGrant, attestation: "a.b.c" }));
}

export async function lateHoldDoors(o: Oracle): Promise<void> {
  const [holder, receipt] = (await newKeys(2)) as [Key, Key];
  const scopes = [spend(500), spend(300, { mcc: ["5411", "5812"] })].sort();
  const proof = await forgeRoot(holder, rootRequest({ scopes, max_uses: 2, exp: NOW + 40 * 86_400 }));
  for (const [kind, store] of [["memory", m.createMemorySpendStore()], ["sqlite", m.createSqlSpendStore(sqliteStorage())]] as const) {
    let clock = NOW;
    let rootId = "";
    const holds = pay.createLedgerSpendHoldStore({ store, now: () => clock });
    const late: Array<Promise<void>> = [];
    /** Holds the store's answer back until the purchase has been declined. */
    let answer: Promise<void> = Promise.resolve();
    const make = (isLate: boolean): pay.CardAuthorizer =>
      pay.createCardAuthorizer({
        expectedRpId: RP_ID, expectedOrigin: ORIGIN, now: () => clock, receiptKey: { kid: "r", privateKey: receipt.privateKey }, ...(isLate ? { holdTimeoutMs: 5 } : {}), waitUntil: (work) => void late.push(work),
        holds: { reserve: async (r) => { rootId = r.rootId; await answer; return holds.reserve(r); }, abort: holds.abort },
      });
    const buy = async (id: string, amountCents: number, mcc = "5411", isLate = false): Promise<string> => (await make(isLate).authorize({ request: { authorizationId: id, amountCents, currency: "USD", mcc }, proof, enrolledPasskeys: [holder.jwk] })).code;
    const buyLate = async (id: string, amountCents: number): Promise<string> => {
      const { promise, resolve } = Promise.withResolvers<void>();
      answer = promise;
      const code = await buy(id, amountCents, "5411", true);
      resolve();
      answer = Promise.resolve();
      await Promise.all(late.splice(0));
      return code;
    };

    o.code(`${kind} late hold`, await buyLate("a", 300), "hold_unavailable");
    o.code(`${kind} the late hold's money and use came back`, await buy("b", 300), "approved");
    o.code(`${kind} the smaller scope is full`, await buy("c", 1), "cap_exceeded");
    o.code(`${kind} the wider scope has room`, await buy("d", 200, "7995"), "approved");
    o.code(`${kind} both uses are spent`, await buy("e", 1, "7995"), "exhausted");
    // The network retransmits "b", and that attempt times out too. The approved purchase stands.
    o.code(`${kind} late retransmission`, await buyLate("b", 300), "hold_unavailable");
    o.same(`${kind} an approved hold survives a late copy`, holds.capture(rootId, "b"), true);
    o.same(`${kind} nothing to abort`, [holds.abort(rootId, "b"), holds.abort(rootId, "nope")], [false, false]);
    o.same(`${kind} abort gives the use back once`, [holds.abort(rootId, "d"), holds.abort(rootId, "d")], [true, false]);
    o.code(`${kind} the aborted use is free again`, await buy("f", 200, "7995"), "approved");
    clock += 8 * 86_400;
    o.same(`${kind} a lapsed hold still owes its use`, [holds.abort(rootId, "f"), holds.abort(rootId, "f")], [true, false]);
    // The next purchase sweeps "g" away before its late answer is withdrawn.
    o.code(`${kind} the use came back again`, await buy("g", 1, "7995"), "approved");
    clock += 8 * 86_400;
    o.code(`${kind} no use for another`, await buy("h", 1, "7995"), "exhausted");
    store.transaction(() => { for (const due of store.listDue(clock, 9)) store.putHold({ ...due, status: "expired", ended_at: clock }); });
    o.same(`${kind} abort after a sweep`, holds.abort(rootId, "g"), true);
    const own = (holdId: string): pay.SpendHoldRequest => ({ holdId, rootId: "own", chainDigest: "c", scope: "s", amountCents: 1, currency: "USD", hops: [{ hopId: "own", scopeKey: "s", capCents: 5, maxUses: 1 }], now: clock, expiresAt: clock + 9 });
    o.same(`${kind} a released hold keeps its use`, [holds.reserve(own("p")).ok, holds.release("own", "p"), holds.abort("own", "p"), holds.reserve(own("q"))], [true, true, false, { ok: false, code: "exhausted" }]);
    const doomed = { ...own("p"), rootId: "gone", hops: [{ hopId: "gone", scopeKey: "s", capCents: 5, maxUses: 1 }] };
    holds.reserve(doomed);
    store.transaction(() => store.markRevoked("gone", clock));
    o.same(`${kind} nothing to abort under a revoked root`, holds.abort("gone", "p"), false);
    await o.throws(`${kind} a use limit that is not whole`, "Error", async () => holds.reserve({ holdId: "z", rootId: "r", chainDigest: "c", scope: "s", amountCents: 1, currency: "USD", hops: [{ hopId: "r", scopeKey: "s", capCents: 5, maxUses: 1.5 }], now: clock, expiresAt: clock + 9 }));
    o.same(`${kind} and nothing was held`, store.getBucket("r", "s") ?? null, null);
  }
}
