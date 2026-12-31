/** One call per outcome of the core package's stateful and structural doors, each with its exact expected code. */

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runCli } from "../../../packages/core/dist/cli/main.js";
import * as m from "../../../packages/core/dist/index.js";
import { createMemoryAuthority, type MemoryAuthority } from "../../../packages/core/dist/testing/index.js";
import { authDataFor, clientDataFor, forgeAssertion, forgeJws, forgeLegacyRoot, forgeRoot, nested, newKeys, NOW, ORIGIN, rootRequest, RP_ID, type Key } from "./forge.js";
import type { Oracle } from "./oracle.js";
import { FUZZ_REGISTRY } from "./scope-model.js";

const TOOL = "mandate:tool:call?max_amount=10&tool=pay";
const SPEND = (max: number): string => `mandate:payments:spend?currency=USD&max=${max}`;
export const tagOf = (r: { readonly _tag: string }): string => ("code" in r ? String(r.code) : r._tag);

async function assertionFor(key: Key, challenge: string, over: { flags?: number; origin?: string; type?: string; rpId?: string } = {}): Promise<m.WebAuthnAssertion> {
  const wa = await forgeAssertion(key, { authData: await authDataFor(over.rpId ?? RP_ID, over.flags ?? 5), clientData: clientDataFor(challenge, over.origin, over.type) });
  return { credential_id: "Y3JlZA", client_data_json: wa.clientDataJSON, authenticator_data: wa.authenticatorData, signature: wa.signature };
}

interface Bench {
  readonly authority: MemoryAuthority;
  readonly clock: { now: number };
  readonly root: (over?: Partial<m.MandateRootRequest>) => Promise<m.MandateMintResult>;
  readonly key: Key;
}

function bench(key: Key): Bench {
  const clock = { now: NOW };
  const authority = createMemoryAuthority({ now: () => clock.now, registry: FUZZ_REGISTRY, rpId: RP_ID, origin: ORIGIN });
  authority.registerPasskey("Y3JlZA", key.jwk);
  const root = async (over: Partial<m.MandateRootRequest> = {}): Promise<m.MandateMintResult> => {
    const request = rootRequest({ scopes: [TOOL, SPEND(500)], max_depth: 2, max_uses: 5, ...over });
    return authority.mintRoot({ request, assertion: await assertionFor(key, await m.rootRequestDigest(request)) });
  };
  return { authority, clock, root, key };
}

function minted(r: m.MandateMintResult | m.MandateClaimResult): m.MandateMinted {
  if (r._tag !== "minted") throw new Error(`setup refused: ${tagOf(r)}`);
  return r;
}

export async function authorityDoors(o: Oracle): Promise<void> {
  const [key, stranger] = (await newKeys(2)) as [Key, Key];
  const { authority, clock, root } = bench(key);
  const request = rootRequest({ scopes: [TOOL], max_depth: 1 });
  const digest = await m.rootRequestDigest(request);
  const mint = async (name: string, want: string, assertion: m.WebAuthnAssertion | null, req: unknown = request): Promise<void> => o.code(`mintRoot ${name}`, tagOf(await authority.mintRoot({ request: req, assertion })), want);

  await mint("valid", "minted", await assertionFor(key, digest));
  await mint("no assertion", "agent_root", null);
  await mint("agent principal", "agent_root", await assertionFor(key, digest), { ...request, principal: { _tag: "session", session_id: "s" } });
  await mint("no principal", "agent_root", await assertionFor(key, digest), { ...request, principal: null });
  await mint("another passkey", "agent_root", await assertionFor(stranger, digest));
  await mint("unknown credential", "agent_root", { ...(await assertionFor(key, digest)), credential_id: "b3RoZXI" });
  await mint("another digest", "agent_root", await assertionFor(key, `${digest.slice(0, -1)}A`));
  await mint("no user verification", "agent_root", await assertionFor(key, digest, { flags: 1 }));
  await mint("another origin", "agent_root", await assertionFor(key, digest, { origin: "https://evil.test" }));
  await mint("another relying party", "agent_root", await assertionFor(key, digest, { rpId: "evil.test" }));
  await mint("malformed assertion", "agent_root", { ...(await assertionFor(key, digest)), signature: "not base64!" });
  for (const input of [null, "x", {}, { request: null }, []]) o.code("mintRoot not a request", tagOf(await authority.mintRoot(input)), "agent_root");
  await o.throws("mintRoot malformed terms", "TypeError", async () => authority.mintRoot({ request: { ...request, max_uses: 0 }, assertion: await assertionFor(key, digest) }));
  o.code("mintRoot unregistered scope", tagOf(await root({ scopes: ["mandate:nope:nope"] })), "widened");
  o.code("mintRoot direct root with depth", tagOf(await root({ scopes: ["mandate:signer:grant?kind=owner"], max_depth: 1 })), "widened");
  o.code("mintRoot direct root", tagOf(await root({ scopes: ["mandate:signer:grant?kind=owner"], max_depth: 0 })), "minted");
  o.code("mintRoot at exp", tagOf(await root({ exp: NOW })), "expired");
  o.code("mintRoot one second left", tagOf(await root({ exp: NOW + 1 })), "minted");

  const top = minted(await root());
  const principal = { _tag: "session", session_id: "s1" } as const;
  const child = { exp: NOW + 100, max_depth: 1, max_uses: 2, scopes: [TOOL], principal };
  const agent = { _tag: "agent" } as const;
  const sub = async (name: string, want: string, over: Partial<m.MandateChildTerms> = {}, caller: m.MandateMintCaller = agent, parent = top.handle, session = "s1"): Promise<m.MandateMintResult> => {
    const r = await authority.mintChild({ parent, session, child: { ...child, ...over } }, caller);
    o.code(`mintChild ${name}`, tagOf(r), want);
    return r;
  };
  const kid = minted(await sub("valid", "minted"));
  await sub("same depth", "widened", { max_depth: 2 });
  await sub("later exp", "widened", { exp: NOW + 3601 });
  await sub("exp equal to parent", "minted", { exp: NOW + 3600 });
  await sub("more uses than remain", "widened", { max_uses: 6 });
  await sub("all remaining uses", "minted", { max_uses: 5 });
  await sub("wider scope", "widened", { scopes: ["mandate:tool:call?max_amount=11&tool=pay"] });
  await sub("direct root scope", "widened", { scopes: ["mandate:signer:grant?kind=owner"] });
  await sub("already expired", "expired", { exp: NOW });
  await sub("principal of another session", "widened", { principal: { _tag: "session", session_id: "s2" } });
  await sub("member principal from an agent", "widened", { principal: { _tag: "member", member_id: "m1" } });
  await sub("member principal from the member", "minted", { principal: { _tag: "member", member_id: "m1" } }, { _tag: "member", member_id: "m1" });
  await sub("another session", "mandate_out_of_path", { principal: { _tag: "session", session_id: "s2" } }, agent, top.handle, "s2");
  await sub("malformed terms", "widened", { max_uses: 0 });
  await sub("malformed session", "widened", {}, agent, top.handle, "bad session");
  await sub("unknown handle", "unknown_mandate", {}, agent, m.formatMandateHandle("01J00000000000000000000000", m.generateMandateHandleSecret()));
  const leaf = minted(await sub("depth 0", "minted", { max_depth: 0 }));
  await sub("under depth 0", "widened", { max_depth: 0, max_uses: 1 }, agent, leaf.handle);

  const use = async (name: string, want: string, handle: string, session: string, scope = TOOL): Promise<void> => o.code(`use ${name}`, tagOf(await authority.use({ handle, session, scope })), want);
  await use("child", "granted", kid.handle, "k1");
  o.same("use charges every hop", [authority.node(top.mandate_id)!.uses_spent, authority.node(kid.mandate_id)!.uses_spent], [1, 1]);
  await use("from another session", "mandate_out_of_path", kid.handle, "k2");
  await use("uncovered", "not_covered", kid.handle, "k1", "mandate:tool:call?tool=other");
  await use("last one", "granted", kid.handle, "k1");
  await use("one too many", "exhausted", kid.handle, "k1");
  await sub("under an exhausted parent", "exhausted", { max_depth: 0, max_uses: 1, principal: { _tag: "session", session_id: "k1" } }, agent, kid.handle, "k1");
  await use("garbage handle", "unknown_mandate", "mnd_nope", "s");
  await use("handle of another tenant", "unknown_mandate", top.handle.replace(/^mnd_.{26}/, "mnd_01J00000000000000000000009"), "s1");
  const shared = minted(await root({ max_uses: 1 }));
  const siblings = await Promise.all(["a", "b"].map((s) => authority.mintChild({ parent: shared.handle, session: "s1", child: { ...child, max_uses: 1, principal } }, agent).then((r) => [minted(r).handle, s] as const)));
  o.same("siblings share the parent's use", (await Promise.all(siblings.map(([handle, session]) => authority.use({ handle, session, scope: TOOL })))).map(tagOf).sort(), ["exhausted", "granted"]);

  const spender = minted(await root({ max_uses: 2 }));
  const reserve = async (name: string, want: string, over: Record<string, unknown> = {}): Promise<string> => {
    const r = await authority.reserveSpend({ handle: spender.handle, session: "p", scope: SPEND(100), idempotency_key: "k1", ...over });
    o.code(`reserveSpend ${name}`, tagOf(r), want);
    return r._tag === "held" ? r.hold.hold_id : "";
  };
  const hold = await reserve("valid", "held");
  await reserve("retry", "held");
  o.same("a retry spends no use", authority.node(spender.mandate_id)!.uses_spent, 1);
  await reserve("uncapped scope", "not_covered", { scope: TOOL, idempotency_key: "k2" });
  await reserve("over cap", "not_covered", { scope: SPEND(501), idempotency_key: "k2" });
  await reserve("from another session", "mandate_out_of_path", { session: "q" });
  await reserve("no room", "cap_exceeded", { scope: SPEND(401), idempotency_key: "k2" });
  const second = await reserve("last use", "held", { scope: SPEND(400), idempotency_key: "k3", ttl_seconds: 10 });
  await reserve("no uses", "exhausted", { scope: SPEND(1), idempotency_key: "k4" });
  const door = { handle: spender.handle, session: "p", hold_id: hold };
  o.code("captureSpend another mandate's hold", tagOf(await authority.captureSpend({ ...door, handle: top.handle, session: "s1" })), "unknown_hold");
  o.code("captureSpend another session", tagOf(await authority.captureSpend({ ...door, session: "q" })), "mandate_out_of_path");
  o.code("captureSpend over", tagOf(await authority.captureSpend({ ...door, amount: 101 })), "capture_exceeds_hold");
  o.code("captureSpend part", tagOf(await authority.captureSpend({ ...door, amount: 40 })), "captured");
  o.same("captureSpend settles the part", authority.spend.balance(spender.mandate_id, SPEND(500)), { mandate_id: spender.mandate_id, scope: SPEND(500), max: 500, settled: 40, held: 400 });
  o.code("releaseSpend after capture", tagOf(await authority.releaseSpend(door)), "hold_not_active");
  o.code("releaseSpend another mandate's hold", tagOf(await authority.releaseSpend({ ...door, handle: top.handle, session: "s1" })), "unknown_hold");
  o.code("releaseSpend another session", tagOf(await authority.releaseSpend({ ...door, session: "q" })), "mandate_out_of_path");
  clock.now += 10;
  o.code("captureSpend after ttl", tagOf(await authority.captureSpend({ ...door, hold_id: second })), "hold_expired");

  o.same("revoke ends the subtree", (await authority.revoke(top.mandate_id)).revoked.includes(leaf.mandate_id), true);
  o.same("revoke twice", (await authority.revoke(top.mandate_id)).revoked, []);
  await use("revoked child", "revoked", leaf.handle, "l");
  await sub("under a revoked parent", "revoked");
  const brief = minted(await root({ exp: clock.now + 5 }));
  clock.now += 5;
  await use("at exp", "expired", brief.handle, "s");
}

export async function requestDoors(o: Oracle): Promise<void> {
  const [key, stranger] = (await newKeys(2)) as [Key, Key];
  const { authority, clock } = bench(key);
  const signer = { _tag: "member", member_id: "m1" } as const;
  const terms = { exp: NOW + 5000, max_depth: 1, max_uses: 1, scopes: [TOOL] };
  const open = (over: Partial<typeof terms> = {}, ttl_seconds = 60) => authority.createRequest({ terms: { ...terms, ...over }, ttl_seconds });
  const sign = async (id: string, by = key): Promise<string> => {
    const view = authority.listRequests().find((r) => r.request_id === id);
    const challenge = view === undefined ? "x" : await m.rootRequestDigest(m.mandateRootRequestOf(view, signer));
    return tagOf(await authority.signRequest(id, signer, await assertionFor(by, challenge)));
  };
  const a = await open();
  o.code("claim before signing", tagOf(await authority.claimRequest(a.request_id, a.claim_token)), "pending");
  o.code("sign unknown", await sign("nope"), "unknown_request");
  o.code("sign with another passkey", await sign(a.request_id, stranger), "agent_root");
  o.code("sign", await sign(a.request_id), "signed");
  o.code("sign twice", await sign(a.request_id), "already_signed");
  o.code("claim with another token", tagOf(await authority.claimRequest(a.request_id, m.generateMandateClaimToken())), "unknown_request");
  o.code("claim with a malformed token", tagOf(await authority.claimRequest(a.request_id, "mct_x")), "unknown_request");
  o.code("claim another request", tagOf(await authority.claimRequest("nope", a.claim_token)), "unknown_request");
  o.code("claim", tagOf(await authority.claimRequest(a.request_id, a.claim_token)), "minted");
  o.code("claim twice", tagOf(await authority.claimRequest(a.request_id, a.claim_token)), "already_claimed");
  o.code("sign after claim", await sign(a.request_id), "already_claimed");

  const race = await open();
  o.same("two signers race", (await Promise.all([sign(race.request_id), sign(race.request_id)])).sort(), ["already_signed", "signed"]);
  const claims = await Promise.all([1, 2].map(() => authority.claimRequest(race.request_id, race.claim_token)));
  o.same("two claims race", claims.map(tagOf).sort(), ["already_claimed", "minted"]);

  const wide = await open({ scopes: ["mandate:signer:grant?kind=owner"] });
  o.code("sign direct root with depth", await sign(wide.request_id), "widened");
  const gone = await open();
  await sign(gone.request_id);
  await authority.revoke(authority.listRequests().find((r) => r.request_id === gone.request_id)!.mandate_id!);
  o.code("claim after revocation", tagOf(await authority.claimRequest(gone.request_id, gone.claim_token)), "revoked");

  const short = await open({ exp: NOW + 30 }, 120);
  const signedShort = await open({ exp: NOW + 30 }, 120);
  o.code("sign short", await sign(signedShort.request_id), "signed");
  const late = await open();
  clock.now += 30;
  o.code("sign at mandate exp", await sign(short.request_id), "expired");
  o.code("claim at mandate exp", tagOf(await authority.claimRequest(signedShort.request_id, signedShort.claim_token)), "expired");
  clock.now += 30;
  o.code("sign at request expiry", await sign(late.request_id), "request_expired");
  o.code("claim at request expiry", tagOf(await authority.claimRequest(late.request_id, late.claim_token)), "request_expired");

  for (const ttl of [59, 86_401, 60.5]) await o.throws(`request ttl ${ttl}`, "TypeError", () => open({}, ttl));
  await open({}, 60);
  await open({}, 86_400);
  await o.throws("request with bad terms", "TypeError", () => open({ max_uses: 0 }));
  await o.throws("tenant id", "TypeError", async () => createMemoryAuthority({ orgId: "nope" }));
  await o.throws("issuer", "TypeError", async () => createMemoryAuthority({ issuer: "http://a.test" }));
  await o.throws("event url", "TypeError", async () => createMemoryAuthority({ signUrlBase: "http://a.test", onEvent: () => undefined }));

  // With no passkey enrolled, the reference authority still insists on the exact challenge and ceremony type.
  const open2 = createMemoryAuthority({ now: () => NOW });
  const custom = createMemoryAuthority({ now: () => NOW, verifyAssertion: () => true });
  const denied = createMemoryAuthority({ now: () => NOW, verifyAssertion: () => false });
  const request = rootRequest({ scopes: [TOOL] });
  const digest = await m.rootRequestDigest(request);
  const tryAll = async (name: string, wants: readonly [string, string, string], assertion: m.WebAuthnAssertion): Promise<void> =>
    o.same(name, await Promise.all([open2, custom, denied].map(async (x) => tagOf(await x.mintRoot({ request, assertion })))), wants);
  await tryAll("unverified authority, right challenge", ["minted", "minted", "agent_root"], await assertionFor(key, digest));
  await tryAll("unverified authority, wrong challenge", ["agent_root", "agent_root", "agent_root"], await assertionFor(key, "x"));
  await tryAll("unverified authority, create ceremony", ["agent_root", "agent_root", "agent_root"], await assertionFor(key, digest, { type: "webauthn.create" }));
  for (const client_data_json of [m.base64UrlEncode(m.utf8Encode("nope")), "_w", "A", m.base64UrlEncode(m.utf8Encode("[]"))]) {
    await tryAll("unverified authority, unreadable client data", ["agent_root", "agent_root", "agent_root"], { ...(await assertionFor(key, digest)), client_data_json });
  }
}

export async function stampDoors(o: Oracle): Promise<void> {
  const [key, other] = (await newKeys(2)) as [Key, Key];
  const id = "01J00000000000000000000001";
  const id2 = "01J00000000000000000000002";
  const fields = { id, use_id: id, root_id: id, scope: TOOL, chain_digest: "a".repeat(43) };
  const claims = { use_id: id, mandate_id: id, root_id: id, scope: TOOL, chain_digest: "a".repeat(43), iat: NOW, iss: "https://a.test", org_id: "org_1" };
  const jwks = { keys: ["junk", { ...other.jwk, kid: "k0" }, { ...key.jwk, kid: "k1" }] };
  const header = { alg: "ES256", kid: "k1", typ: "mandate-use+jws" };
  const signed = async (over: Record<string, unknown> = {}, h: unknown = header, by = key): Promise<string> => forgeJws(by, h, { ...claims, ...over });
  const check = async (name: string, want: string, stamp: unknown, set: unknown = jwks, options?: m.VerifyMandateStampOptions | string): Promise<void> => {
    const r = await m.verifyMandateStamp(stamp, set, options);
    o.code(`stamp ${name}`, r.verified ? "verified" : r.reason, want);
  };
  const good = { ...fields, attestation: await signed() };
  await check("valid", "verified", good);
  await check("no keys", "jwks_unavailable", good, null);
  o.same("stamp with undefined keys", await m.verifyMandateStamp(good, undefined), { verified: false, reason: "jwks_unavailable" });
  await check("key set of the wrong shape", "unknown_key", good, { keys: "k1" });
  await check("key set is an array", "unknown_key", good, []);
  await check("another kid", "unknown_key", { ...fields, attestation: await signed({}, { ...header, kid: "k9" }) });
  await check("unusable key", "unknown_key", good, { keys: [{ ...key.jwk, kid: "k1", d: key.jwk.x }] });
  await check("off-curve key", "unknown_key", good, { keys: [{ ...key.jwk, kid: "k1", y: key.jwk.x }] });
  await check("no kid", "malformed", { ...fields, attestation: await signed({}, { ...header, kid: undefined }) });
  await check("empty kid", "malformed", { ...fields, attestation: await signed({}, { ...header, kid: "" }) });
  await check("alg none", "malformed", { ...fields, attestation: await signed({}, { ...header, alg: "none" }) });
  for (const typ of ["mandate-card-receipt+jws", "mandate-link+jws", "MANDATE-USE+JWS", "JWT", undefined]) {
    await check(`typ ${typ ?? "missing"}`, "malformed", { ...fields, attestation: await signed({}, { ...header, typ }) });
  }
  for (const claim of [{ nbf: NOW + 60 }, { exp: NOW - 60 }, { aud: "x" }]) {
    await check(`undeclared ${Object.keys(claim)[0]}`, "malformed", { ...fields, attestation: await signed(claim) });
  }
  await check("undeclared claim, signed by another key", "bad_signature", { ...fields, attestation: await signed({ aud: "x" }, header, other) });
  await check("payload is not json", "malformed", { ...fields, attestation: `${good.attestation.split(".")[0]}.AAAA.AAAA` });
  await check("not a stamp", "malformed", { ...good, id: "x" });
  await check("short signature", "bad_signature", { ...fields, attestation: `${good.attestation.slice(0, good.attestation.lastIndexOf("."))}.${m.base64UrlEncode(new Uint8Array(63).fill(1))}` });
  await check("signed by another key", "bad_signature", { ...fields, attestation: await signed({}, header, other) });
  for (const [k, v] of Object.entries({ use_id: id2, mandate_id: id2, root_id: id2, scope: "mandate:tool:call?tool=x", chain_digest: "b".repeat(43) })) {
    await check(`other ${k}`, "stamp_mismatch", { ...fields, attestation: await signed({ [k]: v }) });
  }
  await check("expected org", "verified", good, jwks, "org_1");
  await check("other org", "stamp_mismatch", good, jwks, "org_2");
  await check("other issuer", "stamp_mismatch", good, jwks, { expectedIssuer: "https://b.test" });
  const bare = { ...fields, attestation: await signed({ iss: undefined, org_id: undefined }) };
  await check("org and issuer not signed", "verified", bare, jwks, { expectedOrgId: "org_1", expectedIssuer: "https://a.test" });
  await check("org required", "stamp_mismatch", bare, jwks, { expectedOrgId: "org_1", requireOrgId: true });
  await check("issuer required", "stamp_mismatch", bare, jwks, { expectedIssuer: "https://a.test", requireIssuer: true });
}

/** Predicates over untrusted values: `[name, value, accepted]`. */
export async function validatorDoors(o: Oracle): Promise<void> {
  const [key] = (await newKeys(1)) as [Key];
  const digest = await m.rootRequestDigest(rootRequest({ scopes: [TOOL] }));
  const assertion = await assertionFor(key, digest);
  const ulid = "01J00000000000000000000001";
  const stamp = { id: ulid, use_id: ulid, root_id: ulid, scope: TOOL, chain_digest: digest, attestation: "a.b.c" };
  const request = rootRequest({ scopes: [TOOL] });
  const terms = { exp: NOW, max_depth: 0, max_uses: 1, scopes: [TOOL] };
  const child = { ...terms, principal: { _tag: "session", session_id: "s" } };
  const junk = [null, undefined, 1, "x", [], {}];
  const table: ReadonlyArray<readonly [name: string, fn: (v: unknown) => boolean, yes: ReadonlyArray<unknown>, no: ReadonlyArray<unknown>]> = [
    ["isMandateDigest", m.isMandateDigest, [digest], [...junk, `${digest}A`, digest.slice(1)]],
    ["isMandateIssuer", m.isMandateIssuer, ["https://a.test", "https://a.test:8443", `https://${"a".repeat(247)}`], [...junk, "http://a.test", "https://a.test/x", `https://${"a".repeat(248)}`]],
    ["isMandateSessionId", m.isMandateSessionId, ["s", "s".repeat(128)], [...junk.filter((v) => v !== "x"), "", "s".repeat(129), "a b"]],
    ["isNumericDate", m.isNumericDate, [0, NOW, 253_402_300_799], [null, "1", -1, 1.5, Number.NaN, 253_402_300_800]],
    ["isMaxDepth", m.isMaxDepth, [0, 16], [null, "1", -1, 17, 0.5]],
    ["isMaxUses", m.isMaxUses, [1, 10_000], [null, "1", 0, 10_001, 1.5]],
    ["isMandateScopeList", m.isMandateScopeList, [[TOOL], Array(16).fill(TOOL)], [...junk, Array(17).fill(TOOL), [TOOL, "x"], ["mandate:tool:call?tool=a&max_amount=1"]]],
    ["isMandatePrincipal", m.isMandatePrincipal, [{ _tag: "member", member_id: "m" }, { _tag: "session", session_id: "s" }], [...junk, { _tag: "member", member_id: 1 }, { _tag: "member", member_id: "a b" }, { _tag: "other", session_id: "s" }, { _tag: "session" }, { _tag: "other", member_id: "m" }]],
    ["isMandateMemberPrincipal", m.isMandateMemberPrincipal, [{ _tag: "member", member_id: "m" }], [...junk, { _tag: "session", session_id: "s" }]],
    ["isMandateCnf", m.isMandateCnf, [{ jwk: key.jwk }], [...junk, { jwk: null }, { jwk: { ...key.jwk, d: "x" } }]],
    ["isWebAuthnAssertion", m.isWebAuthnAssertion, [assertion, { ...assertion, user_handle: "dQ" }], [...junk, { ...assertion, user_handle: 1 }, { ...assertion, user_handle: "a b" }, ...["credential_id", "client_data_json", "authenticator_data", "signature"].flatMap((k) => [{ ...assertion, [k]: 1 }, { ...assertion, [k]: "a b" }, { ...assertion, [k]: "" }])]],
    ["isMandateRootRequest", m.isMandateRootRequest, [request, { ...request, cnf: { jwk: key.jwk } }, { ...request, request_id: "r".repeat(128) }], [...junk, ...Object.entries({ request_id: "", iat: -1, exp: "1", max_depth: 17, max_uses: 0, scopes: [], principal: child.principal, cnf: {} }).map(([k, v]) => ({ ...request, [k]: v })), { ...request, request_id: 1 }, { ...request, request_id: "r".repeat(129) }]],
    ["isMandateRequestTerms", m.isMandateRequestTerms, [terms], [...junk, { ...terms, exp: -1 }, { ...terms, max_depth: 17 }, { ...terms, max_uses: 0 }, { ...terms, scopes: [] }]],
    ["isMandateChildTerms", m.isMandateChildTerms, [child], [...junk, { ...child, exp: -1 }, { ...child, max_depth: 17 }, { ...child, max_uses: 0 }, { ...child, scopes: [] }, { ...child, principal: {} }]],
    ["isMandateStamp", m.isMandateStamp, [stamp, { ...stamp, attestation: `a.b.${"c".repeat(4092)}` }], [...junk, ...["id", "use_id", "root_id", "scope", "chain_digest", "attestation"].flatMap((k) => [{ ...stamp, [k]: "x" }, { ...stamp, [k]: 1 }]), { ...stamp, attestation: `a.b.${"c".repeat(4093)}` }]],
    ["isMandateSignUrl", m.isMandateSignUrl, ["https://a.test", `https://a.test/${"a".repeat(2033)}`], [...junk, "http://a.test", "https://a.test/mnd_x", "https://a.test/?q=1", `https://a.test/${"a".repeat(2034)}`]],
  ];
  for (const [name, fn, yes, no] of table) {
    yes.forEach((v) => o.same(`${name} accepts ${JSON.stringify(v)?.slice(0, 80)}`, fn(v), true));
    no.forEach((v) => o.same(`${name} refuses ${JSON.stringify(v)?.slice(0, 80)}`, fn(v), false));
  }
  o.same("a plain-http issuer's text", m.redactSecrets("a mnd_x b", ["b", ""]), "a mnd_x [REDACTED]");
}

export async function delegationDoors(o: Oracle): Promise<void> {
  const [holder, leaf, next] = (await newKeys(3)) as [Key, Key, Key];
  const opts = { now: NOW, expectedRpId: RP_ID, expectedOrigin: ORIGIN, allowUnenrolledRoot: true };
  const base = rootRequest({ scopes: [TOOL], max_depth: 2, max_uses: 5, cnf: { jwk: leaf.jwk } });
  const proof = await forgeRoot(holder, base);
  const priv = await m.exportPrivateJwk(leaf.privateKey).catch(() => null);
  if (priv === null) throw new Error("setup: key export failed");
  const go = async (name: string, want: string, terms: m.AttenuateOfflineTerms, key: CryptoKey | m.P256PrivateJwk = leaf.privateKey, p: m.MandateOfflineProof = proof, options: m.VerifyOfflineProofOptions = opts): Promise<void> => {
    const r = await m.attenuateOfflineProof(p, key, terms, options);
    o.code(`attenuate ${name}`, r.ok ? "ok" : r.code, want);
  };
  const scopes = [TOOL];
  await go("valid", "ok", { scopes });
  await go("valid jwk", "ok", { scopes, cnf: { jwk: next.jwk }, principal: { _tag: "session", session_id: "s" } }, priv);
  await go("equal bounds", "ok", { scopes, exp: base.exp, max_uses: 5, max_depth: 1 });
  await go("same depth", "widened", { scopes, max_depth: 2 });
  await go("later exp", "widened", { scopes, exp: base.exp + 1 });
  await go("more uses", "widened", { scopes, max_uses: 6 });
  await go("wider scope", "widened", { scopes: ["mandate:tool:call?tool=pay"] });
  await go("expired child", "expired", { scopes, exp: NOW, iat: NOW });
  await go("iat after exp", "invalid_structure", { scopes, iat: base.exp + 1 });
  await go("negative iat", "invalid_structure", { scopes, iat: -1 });
  await go("fractional exp", "invalid_structure", { scopes, exp: NOW + 0.5, iat: NOW });
  await go("depth out of range", "invalid_structure", { scopes, max_depth: -1 });
  await go("zero uses", "invalid_structure", { scopes, max_uses: 0 });
  await go("no scopes", "invalid_structure", { scopes: [] });
  await go("private child key", "invalid_public_key", { scopes, cnf: { jwk: { ...next.jwk, d: "x" } as unknown as m.P256PublicJwk } });
  await go("bad principal", "invalid_structure", { scopes, principal: {} as unknown as m.MandatePrincipal });
  await go("another private key", "invalid_signature", { scopes }, { ...(await m.exportPrivateJwk(next.privateKey)) });
  await go("another crypto key", "invalid_signature", { scopes }, next.privateKey);
  await go("same x, other y", "invalid_signature", { scopes }, { ...priv, y: next.jwk.y });
  await go("other x, same y", "invalid_signature", { scopes }, { ...priv, x: next.jwk.x });
  await go("malformed private key", "invalid_public_key", { scopes }, { ...priv, d: "x" });
  await go("unusable private key", "invalid_public_key", { scopes }, { ...priv, d: "A".repeat(43) });
  await go("under depth 0", "depth_exceeded", { scopes }, leaf.privateKey, await forgeRoot(holder, { ...base, max_depth: 0 }));
  await go("undeclared term", "invalid_structure", { scopes, nbf: 1 } as m.AttenuateOfflineTerms);
  await go("no cnf, private jwk", "missing_cnf_jwk", { scopes }, priv, await forgeRoot(holder, { ...base, cnf: undefined }));
  await go("no cnf", "missing_cnf_jwk", { scopes }, leaf.privateKey, await forgeRoot(holder, { ...base, cnf: undefined }));
  await go("invalid parent", "origin_mismatch", { scopes }, leaf.privateKey, await forgeRoot(holder, base, { origin: "https://evil.test" }));

  const statement = { a: 1 };
  const sha = await m.sha256Hex(m.canonicalJson(statement));
  const root = await forgeLegacyRoot(holder, statement);
  const link = async (over: Record<string, unknown> = {}) => forgeJws(leaf, { alg: "ES256" }, { parent_digest: await m.sha256Hex(m.canonicalJson(root)), statement_sha256: sha, ...over });
  const bundle = { version: "mandate-offline-proof@1", root };
  const see = async (name: string, want: string, b: unknown, options: m.VerifyAttestationOptions = { expectedRpId: RP_ID, expectedOrigin: ORIGIN }): Promise<void> => {
    const r = await m.verifyAttestationBundle(b, options);
    o.code(`attestation ${name}`, r.ok ? "ok" : r.code, want);
  };
  await see("valid", "ok", bundle);
  await see("valid child", "ok", { ...bundle, child_attestation: { jws: await link(), public_key_jwk: leaf.jwk } });
  // The root counts as one level, so its payload may use the other 255.
  await see("payload at the nesting limit", "ok", { ...bundle, root: await forgeLegacyRoot(holder, nested(255)) });
  await see("payload past the nesting limit", "invalid_structure", { ...bundle, root: await forgeLegacyRoot(holder, nested(256)) });
  await see("version", "invalid_format", { ...bundle, version: "x" });
  await see("null", "invalid_format", null);
  await see("digest", "digest_mismatch", { ...bundle, root: { ...root, statement_sha256: "0".repeat(64) } });
  for (const k of ["payload", "webauthn", "public_key_jwk"]) await see(`no ${k}`, "invalid_structure", { ...bundle, root: { ...root, [k]: null } });
  await see("no root", "invalid_structure", { ...bundle, root: null });
  for (const k of ["authenticatorData", "clientDataJSON", "signature", "rpId"]) await see(`bad ${k}`, "invalid_structure", { ...bundle, root: { ...root, webauthn: { ...root.webauthn, [k]: 1 } } });
  await see("no user verification", "user_verification_required", { ...bundle, root: await forgeLegacyRoot(holder, statement, { flags: 1 }) });
  await see("another origin", "origin_mismatch", bundle, { expectedOrigin: "https://evil.test" });
  await see("another relying party", "rp_id_mismatch", bundle, { expectedRpId: "evil.test" });
  for (const child of [null, {}, { jws: 1, public_key_jwk: leaf.jwk }, { jws: "a.b.c", public_key_jwk: null }]) await see("malformed child", "invalid_structure", { ...bundle, child_attestation: child });
  await see("child of another key", "invalid_signature", { ...bundle, child_attestation: { jws: await link(), public_key_jwk: next.jwk } });
  await see("child of another root", "chain_link_broken", { ...bundle, child_attestation: { jws: await link({ parent_digest: sha }), public_key_jwk: leaf.jwk } });
  await see("child of another statement", "digest_mismatch", { ...bundle, child_attestation: { jws: await link({ statement_sha256: "0" }), public_key_jwk: leaf.jwk } });
}

/** `mandate exec` must run the pinned command, exactly once, or nothing. */
export async function execDoors(o: Oracle): Promise<void> {
  const scratch = join(process.cwd(), "data/scratch/fuzz");
  mkdirSync(scratch, { recursive: true });
  const dir = mkdtempSync(join(scratch, "exec-"));
  try {
    const [holder] = (await newKeys(1)) as [Key];
    const ran = join(dir, "ran");
    const command = ["/bin/sh", "-c", 'printf "%s" "$1" >> "$2"', "sh", "a; echo $HOME", ran];
    const digest = await m.computeArgvSha256(command);
    const proof = join(dir, "proof.json");
    writeFileSync(proof, JSON.stringify(await forgeRoot(holder, rootRequest({ scopes: [`mandate:exec:run?argv_sha256=${digest}`] }))));
    const effects = (): string => { try { return readFileSync(ran, "utf8"); } catch { return ""; } finally { rmSync(ran, { force: true }); } };
    const go = async (name: string, wantExit: number, wantCode: string, args: ReadonlyArray<string>, argv: ReadonlyArray<string> = command, env: Record<string, string> = {}): Promise<void> => {
      const lines: Array<string> = [];
      const io = { stdout: (l: string) => void lines.push(l), stderr: (l: string) => void lines.push(l), env };
      const exit = await runCli(["exec", ...args, "--json", ...(argv.length > 0 ? ["--", ...argv] : [])], io);
      const text = lines.join("\n");
      const code = /"code": "([a-z0-9_]+)"/.exec(text)?.[1] ?? (text === "" ? "ran" : "usage");
      o.code(`exec ${name}`, code, wantCode);
      o.same(`exec ${name} exit`, exit, wantExit);
      o.same(`exec ${name} effect`, effects(), wantCode === "ran" && argv === command ? "a; echo $HOME" : "");
    };
    const anyKey = "--allow-unenrolled-root";
    const offline = ["--proof", proof, anyKey, "--rp-id", RP_ID, "--origin", ORIGIN, "--now", String(NOW)];
    const pin = `mandate:exec:run?argv_sha256=${digest}`;
    await go("pinned", 0, "ran", [...offline, "--scope", pin]);
    await go("placeholder", 0, "ran", [...offline, "--scope", "mandate:exec:run?argv_sha256={argv_sha256}"]);
    await go("digest filled in", 0, "ran", [...offline, "--scope", "mandate:exec:run"]);
    await go("other arguments", 1, "argv_sha256_mismatch", [...offline, "--scope", pin], [...command, "x"]);
    await go("arguments joined", 1, "argv_sha256_mismatch", [...offline, "--scope", pin], [command.join(" ")]);
    await go("uncovered command", 1, "not_covered", [...offline, "--scope", "mandate:exec:run"], ["/bin/sh", "-c", `echo x > ${ran}`]);
    await go("malformed scope", 1, "scope_unregistered", [...offline, "--scope", "nope"]);
    await go("another relying party", 1, "rp_id_mismatch", [...offline.slice(0, 3), "--rp-id", "evil.test", "--now", String(NOW), "--scope", pin]);
    await go("another origin", 1, "origin_mismatch", [...offline.slice(0, 3), "--origin", "https://evil.test", "--now", String(NOW), "--scope", pin]);
    await go("expired", 1, "expired", ["--proof", proof, anyKey, "--scope", pin, "--now", String(NOW + 3600)]);
    await go("bad clock", 2, "invalid_structure", ["--proof", proof, "--scope", pin, "--now", "1e9"]);
    // The root's passkey must be named, or any passkey explicitly allowed.
    const [stranger] = (await newKeys(1)) as [Key];
    const keyFile = (name: string, data: unknown): string => { const path = join(dir, name); writeFileSync(path, JSON.stringify(data)); return path; };
    const mine = keyFile("mine.json", holder.jwk);
    const theirs = keyFile("theirs.json", [stranger.jwk]);
    const keyed = (...flags: ReadonlyArray<string>): ReadonlyArray<string> => ["--proof", proof, "--now", String(NOW), "--scope", pin, ...flags];
    await go("no enrolled key", 1, "root_key_not_enrolled", keyed());
    await go("another enrolled key", 1, "root_key_not_enrolled", keyed("--enrolled-key", theirs));
    await go("the enrolled key", 0, "ran", keyed("--enrolled-key", mine));
    await go("one of two key files", 0, "ran", keyed("--enrolled-key", theirs, "--enrolled-key", mine));
    await go("both key flags", 2, "invalid_public_key", keyed("--enrolled-key", mine, anyKey));
    await go("no key file", 2, "invalid_public_key", keyed("--enrolled-key", join(dir, "none")));
    const said: Array<string> = [];
    await runCli(["exec", ...keyed("--enrolled-key", join(dir, "none")), "--", ...command], { stdout: () => {}, stderr: (l) => void said.push(l), env: {} });
    o.same("exec names the unreadable key file", said.join("").includes("ENOENT"), true);
    await go("a key file without a key", 2, "invalid_public_key", keyed("--enrolled-key", keyFile("bad.json", [holder.jwk, { kty: "RSA" }])));
    await go("an enrolled key for the Authority", 2, "invalid_structure", ["--authority", "https://a.test", "--scope", pin, "--enrolled-key", mine], command, { MANDATE_HANDLE: "mnd_x" });
    await go("no proof file", 2, "invalid_format", ["--proof", join(dir, "none"), "--scope", pin, "--now", "1"]);
    await go("both sources", 2, "invalid_structure", ["--proof", proof, "--authority", "https://a.test", "--scope", pin]);
    await go("no source", 2, "invalid_structure", ["--scope", pin]);
    await go("no scope", 2, "usage", offline);
    await go("no command", 2, "usage", [...offline, "--scope", pin], []);
    const missing = [join(dir, "missing")];
    writeFileSync(proof, JSON.stringify(await forgeRoot(holder, rootRequest({ scopes: [`mandate:exec:run?argv_sha256=${await m.computeArgvSha256(missing)}`] }))));
    await go("command that does not exist", 1, "invalid_structure", [...offline, "--scope", "mandate:exec:run"], missing);

    let answer: () => Response = () => new Response("{}", { status: 500 });
    let seenAuth: string | null = null;
    const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: (req) => { seenAuth = req.headers.get("authorization"); return answer(); } });
    try {
      const online = ["--authority", `http://127.0.0.1:${server.port}`, "--allow-insecure-http", "--session", "s", "--handle-env", "H", "--token-env", "T", "--scope", pin];
      const env = { H: "mnd_x", T: "token" };
      answer = () => Response.json({ _tag: "granted" });
      await go("online granted", 0, "ran", online, command, env);
      o.same("exec sends the bearer token", seenAuth, "Bearer token");
      answer = () => Response.json({ code: "revoked" }, { status: 403 });
      await go("online refused", 1, "revoked", online, command, env);
      answer = () => Response.json({ _tag: "refused", code: "exhausted" });
      await go("online refused with 200", 1, "exhausted", online, command, env);
      answer = () => Response.json({}, { status: 500 });
      await go("online error", 1, "http_500", online, command, env);
      await go("online without a handle", 1, "unknown_mandate", online, command, {});
      await go("online without a session", 1, "unknown_mandate", online.filter((_, i) => i !== 3 && i !== 4), command, env);
      await go("plain http", 1, "network_error", online.filter((a) => a !== "--allow-insecure-http"), command, env);
    } finally {
      server.stop(true);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export async function spendDoors(o: Oracle): Promise<void> {
  const ctx = { registry: FUZZ_REGISTRY };
  const line = [{ id: "a", exp: NOW + 100, scopes: [SPEND(500)] }, { id: "b", exp: NOW + 50, scopes: [SPEND(300)] }];
  o.same("planSpend", m.planSpend(line, SPEND(100), ctx), { scope: SPEND(100), amount: 100, exp: NOW + 50, budgets: [{ mandate_id: "a", scope: SPEND(500), max: 500 }, { mandate_id: "b", scope: SPEND(300), max: 300 }] });
  o.same("planSpend with no line", m.planSpend([], SPEND(1), ctx), null);
  o.same("planSpend over one hop", m.planSpend(line, SPEND(301), ctx), null);
  o.same("planSpend of an uncapped scope", m.planSpend([{ id: "a", exp: NOW, scopes: [TOOL] }], TOOL, ctx), null);
  o.same("planSpend of an unregistered scope", m.planSpend(line, "mandate:x:y?max=1", ctx), null);
  const plan = m.planSpend(line, SPEND(100), ctx)!;
  const wideScope = "mandate:payments:spend?currency=EUR,USD&max=900";
  const grocer = "mandate:payments:spend?currency=USD&max=80&mcc=5411";
  const caps = (scopes: ReadonlyArray<string>, spend: string): unknown => m.spendCapsOf(scopes, spend, ctx)?.map((c) => c.max) ?? null;
  o.same("every matching scope is a cap", [caps([SPEND(500), wideScope, grocer], SPEND(50)), caps([wideScope, grocer], SPEND(50)), caps([grocer], SPEND(50)), caps([SPEND(500), `${SPEND(500)}&mcc=1111`], `${SPEND(50)}&mcc=5411`)], [[900, 500, 80], [900, 80], null, [500]]);
  o.same("scopes that differ only in max are one cap, the largest", [caps([SPEND(300), SPEND(500), SPEND(400)], SPEND(50)), m.spendCapsOf([SPEND(500), SPEND(500).replace("mandate:", "sr:us:mandate:")], SPEND(5), ctx)?.map((c) => c.scope)], [[500], [SPEND(500)]]);
  o.same("equal caps in two schemes keep one, in either order", m.spendCapsOf([SPEND(500).replace("mandate:", "sr:us:mandate:"), SPEND(500)], SPEND(5), ctx)?.map((c) => c.scope), [SPEND(500)]);
  const spec = (type: Record<string, unknown>): m.MandateParamSpec => ({ required: false, ...type }) as m.MandateParamSpec;
  const max = spec({ type: "int", min: 0, max: 100 });
  const everything = { ...FUZZ_REGISTRY["payments:spend"]!, params: { max, n: spec({ type: "int", min: 0, max: 9 }), l: spec({ type: "level", values: ["low", "high"] }), r: spec({ type: "ref" }), t: spec({ type: "timestamp" }), e: spec({ type: "enum" }) } };
  const meets = (cap: string, spend: string, verb = "x:all"): boolean => m.spendCapOf(m.canonicalScope(`mandate:x:all?max=5&${cap}`)!, m.canonicalScope(`mandate:${verb}?max=1&${spend}`)!, { registry: { "x:all": everything, "x:other": everything } }) !== null;
  const day = (a: number, b: number): string => `t=2028-01-0${a}T00:00:00Z/2028-01-0${b}T00:00:00Z`;
  for (const [cap, spend, want] of [["n=5", "n=5", true], ["n=5", "n=6", false], ["l=low", "l=low", true], ["l=low", "l=high", false], ["e=a", "e=a", true], ["e=a", "e=b", false], ["r=path:a", "r=path:a/b", true], ["r=path:a/b", "r=path:a", true], ["r=path:a", "r=path:b", false], [day(2, 4), day(3, 5), true], [day(3, 5), day(2, 4), true], [day(2, 4), day(4, 5), false], [day(4, 5), day(2, 4), false], ["n=5", "l=low", true]] as const) o.same(`a cap on ${cap} counts a purchase of ${spend}`, meets(cap, spend), want);
  o.same("a cap of another verb", meets("n=5", "n=5", "x:other"), false);
  o.same("spendCapOf", [m.spendCapOf(SPEND(5), SPEND(9), ctx)?.max ?? null, m.spendCapOf(TOOL, SPEND(9), ctx), m.spendCapOf("x", SPEND(9), ctx), m.spendCapOf(SPEND(5), "x", ctx), m.spendCapOf("mandate:payments:spend?currency=EUR&max=5", SPEND(9), ctx)], [5, null, null, null, null]);
  const b = plan.budgets[0]!;
  const ledger = m.createSpendLedger({ store: m.createMemorySpendStore(), now: () => NOW });
  const go = (name: string, want: string, p: unknown, over: Partial<m.SpendReserveInput> = {}): void => o.code(`reserve ${name}`, tagOf(ledger.reserve({ plan: p as m.SpendPlan, idempotency_key: name.replaceAll(" ", "-"), ...over })), want);
  go("valid", "held", plan);
  for (const [name, bad] of Object.entries({
    "null plan": null, "text plan": "x", "no budgets": { ...plan, budgets: [] }, "budgets not a list": { ...plan, budgets: {} }, "null budget": { ...plan, budgets: [null] }, "repeated hop": { ...plan, budgets: [b, b] },
    "zero amount": { ...plan, amount: 0 }, "text amount": { ...plan, amount: "1" }, "unsafe amount": { ...plan, amount: 2 ** 53 }, "empty scope": { ...plan, scope: "" }, "bearer scope": { ...plan, scope: "mnd_x" }, "numeric scope": { ...plan, scope: 1 },
    "negative exp": { ...plan, exp: -1 }, "empty hop id": { ...plan, budgets: [{ ...b, mandate_id: "" }] }, "bearer hop scope": { ...plan, budgets: [{ ...b, scope: "mct_x" }] }, "zero cap": { ...plan, budgets: [{ ...b, max: 0 }] },
    "changed cap": { ...plan, budgets: [{ ...b, max: 499 }] },
  })) go(name, "invalid_spend", bad);
  go("bearer key", "invalid_spend", plan, { idempotency_key: "mnd_x" });
  go("long key", "invalid_spend", plan, { idempotency_key: "k".repeat(256) });
  go("numeric key", "invalid_spend", plan, { idempotency_key: 1 as unknown as string });
  go("longest key", "held", plan, { idempotency_key: "k".repeat(255) });
  go("zero ttl", "invalid_spend", plan, { ttl_seconds: 0 });
  go("long ttl", "invalid_spend", plan, { ttl_seconds: 2_678_401 });
  go("longest ttl", "held", { ...plan, amount: 1 }, { ttl_seconds: 2_678_400 });
  o.same("expire with a bad limit", ledger.expire(0), []);
  o.code("capture unknown", tagOf(ledger.capture({ hold_id: "nope" })), "unknown_hold");
}
