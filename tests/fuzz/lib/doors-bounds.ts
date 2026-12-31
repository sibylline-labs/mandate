/** Limits and malformed values at the core package's parsers: the last value accepted and the first one refused. */

import * as m from "../../../packages/core/dist/index.js";
import { createMemoryAuthority } from "../../../packages/core/dist/testing/index.js";
import { sqliteStorage } from "../../support/sqlite-storage.js";
import { authDataFor, clientDataFor, forgeAssertion, forgeJws, forgeLink, forgeRoot, LINK_HEADER, newKeys, NOW, ORIGIN, rootRequest, RP_ID, segment, signRaw, type Key } from "./forge.js";
import type { Oracle } from "./oracle.js";
import { FUZZ_REGISTRY } from "./scope-model.js";

const TOOL = "mandate:tool:call?tool=pay";
const OPTIONS = { now: NOW, expectedRpId: RP_ID, expectedOrigin: ORIGIN, allowUnenrolledRoot: true };
const json = (v: unknown): string => JSON.stringify(v)?.slice(0, 70) ?? String(v);

export async function encodingDoors(o: Oracle): Promise<void> {
  const text = (v: Uint8Array | null): string | null => (v === null ? null : m.hexEncode(v));
  for (const [input, want] of [["", ""], ["AA", "00"], ["_-8", "ffef"], ["A", null], ["AB", null], ["AA=", null], ["+A", null], [" AA", null], ["AAAAA", null]] as const) o.same(`base64UrlDecode ${json(input)}`, text(m.base64UrlDecode(input)), want);
  for (const [input, want] of [["", ""], ["0aF", null], ["0aFf", "0aff"], ["zz", null], ["0x", null]] as const) o.same(`hexDecode ${input}`, text(m.hexDecode(input)), want);

  const one = [...new Uint8Array(31), 1];
  const raw = (r: ReadonlyArray<number>, s: ReadonlyArray<number>): Uint8Array => Uint8Array.from([...r, ...s]);
  const zero = [...new Uint8Array(32)];
  o.same("p1363ToDer smallest", text(m.p1363ToDer(raw(one, one))), "3006020101020101");
  for (const [name, bytes] of Object.entries({ "63 bytes": raw(one, one).subarray(1), "65 bytes": raw(one, [...one, 1]), "zero r": raw(zero, one), "zero s": raw(one, zero) })) o.same(`p1363ToDer ${name}`, m.p1363ToDer(bytes), null);
  const plain = raw(Array(32).fill(7), Array(32).fill(9));
  o.same("raw signature refused by default", m.derToP1363(plain), null);
  o.same("raw signature when allowed", text(m.derToP1363(plain, { allowRawP1363: true })), text(plain));
  for (const [name, bytes] of Object.entries({ "zero r": raw(zero, one), "zero s": raw(one, zero), "63 bytes": plain.subarray(1) })) o.same(`raw signature, ${name}`, m.derToP1363(bytes, { allowRawP1363: true }), null);
  // Two 29-byte limbs make a DER signature of exactly 64 bytes, the length of a raw one.
  const short = raw([0, 0, 0, ...Array(29).fill(7)], [0, 0, 0, ...Array(29).fill(9)]);
  const der = m.p1363ToDer(short)!;
  o.same("64-byte DER", [der.length, text(m.derToP1363(der)), text(m.derToP1363(der, { allowRawP1363: true }))], [64, text(short), text(short)]);
  const wrongLength = der.slice();
  wrongLength[1]! -= 1;
  o.same("outer length one short", m.derToP1363(wrongLength), null);
}

export async function keyDoors(o: Oracle): Promise<void> {
  const [key] = (await newKeys(1)) as [Key];
  const priv = await m.exportPrivateJwk(key.privateKey, "k1");
  const { d: _d, kid: _kid, ...pub } = priv;
  const short = pub.x.slice(1);
  const see = (name: string, fn: (v: unknown) => unknown, value: unknown, accepted: boolean): void => o.same(`${name} ${json(value)}`, fn(value) !== null, accepted);
  for (const over of [{}, { d: undefined }, { kid: "k".repeat(128) }, { alg: "ES256", use: "sig" }]) see("public jwk", m.normalizeP256PublicJwk, { ...pub, ...over }, true);
  for (const over of [{ kid: 5 }, { kid: "" }, { kid: "k".repeat(129) }, { x: short }, { y: short }, { alg: "ES384" }, { use: "enc" }, { kty: "OKP" }, { crv: "P-384" }, { d: "" }]) see("public jwk", m.normalizeP256PublicJwk, { ...pub, ...over }, false);
  see("private jwk", m.normalizeP256PrivateJwk, priv, true);
  for (const over of [{ x: short }, { y: short }, { d: short }, { kty: "OKP" }, { crv: "P-384" }]) see("private jwk", m.normalizeP256PrivateJwk, { ...priv, ...over }, false);
  for (const junk of [null, [], "x", 1]) {
    see("public jwk", m.normalizeP256PublicJwk, junk, false);
    see("private jwk", m.normalizeP256PrivateJwk, junk, false);
    o.same(`import ${json(junk)}`, [await m.importP256SignKey(junk), await m.importP256VerifyKey(junk)], [null, null]);
  }
  const kidOf = (kid: unknown): unknown => m.normalizeP256PrivateJwk({ ...priv, kid })?.kid;
  o.same("private jwk kid", ["k", "k".repeat(128), "", "k".repeat(129), 5].map(kidOf), ["k", "k".repeat(128), undefined, undefined, undefined]);
  const p384 = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"])) as CryptoKeyPair;
  await o.throws("export of a P-384 public key", "TypeError", () => m.exportPublicJwk(p384.publicKey));
  await o.throws("export of a P-384 private key", "TypeError", () => m.exportPrivateJwk(p384.privateKey));
}

export async function jwsDoors(o: Oracle): Promise<void> {
  const [key] = (await newKeys(1)) as [Key];
  const check = async (name: string, want: string, jws: unknown, jwk: unknown = key.jwk, options: { expectedTyp?: string; maxLength?: number } = {}): Promise<void> => {
    const r = await m.verifyCompactEs256Jws(jws, jwk, options);
    o.code(`jws ${name}`, r.ok ? "ok" : r.code, want);
  };
  const header = { alg: "ES256" };
  const good = await forgeJws(key, header, { a: 1 });
  const [h, p, s] = good.split(".") as [string, string, string];
  await check("valid", "ok", good);
  await check("valid with a crypto key", "ok", good, await m.importP256VerifyKey(key.jwk));
  await check("at the length limit", "ok", good, key.jwk, { maxLength: good.length });
  await check("over the length limit", "bad_jws", good, key.jwk, { maxLength: good.length - 1 });
  for (const bad of ["", 5, null, [good], `${h}.${p}`, `${good}.${s}`, `${good}.`, `.${p}.${s}`, `${h}..${s}`, `${h}.${p}.`, `${h}=.${p}.${s}`, `${h}.${p}=.${s}`, `${h}.${p}.${s}=`]) await check(json(bad), "bad_jws", bad);
  const utf8 = new Uint8Array([0x22, 0xff, 0x22]);
  for (const [name, a, b] of [["header not utf-8", utf8, {}], ["payload not utf-8", header, utf8], ["header null", "null", {}], ["header array", '[{"alg":"ES256"}]', {}], ["header text", '"ES256"', {}], ["payload null", header, "null"], ["payload array", header, "[]"], ["payload text", header, '"x"'], ["payload number", header, "1"], ["no alg", {}, {}], ["alg number", { alg: 1 }, {}], ["typ number", { ...header, typ: 1 }, {}], ["kid number", { ...header, kid: 1 }, {}], ["crit", { ...header, crit: ["exp"] }, {}], ["crit null", { ...header, crit: null }, {}]] as const) {
    await check(name, "bad_jws", await forgeJws(key, a, b));
  }
  await check("signature of 63 bytes", "invalid_signature", `${h}.${p}.${m.base64UrlEncode(m.base64UrlDecode(s)!.subarray(1))}`);
  for (const jwk of [null, "x", {}, { ...key.jwk, d: "x" }]) await check(`key ${json(jwk)}`, "invalid_public_key", good, jwk);
  for (const maxLength of [undefined, 9000]) await check(`long token, limit ${maxLength}`, maxLength === undefined ? "bad_jws" : "ok", await forgeJws(key, header, { a: "a".repeat(6100) }), key.jwk, maxLength === undefined ? {} : { maxLength });
}

export async function assertionDoors(o: Oracle): Promise<void> {
  const [key] = (await newKeys(1)) as [Key];
  const challenge = "Y2hhbGxlbmdl";
  const good = await forgeAssertion(key, { authData: await authDataFor(RP_ID, 5), clientData: clientDataFor(challenge) });
  const options = { expectedChallenge: challenge, expectedRpId: RP_ID, expectedOrigin: ORIGIN };
  const check = async (name: string, want: string, over: Record<string, unknown>, opts: Partial<m.VerifyWebAuthnOptions> = {}): Promise<void> => {
    const r = await m.verifyWebAuthnAssertion({ ...good, ...over }, key.jwk, { ...options, ...opts });
    o.code(`assertion ${name}`, r.ok ? "ok" : r.code, want);
  };
  await check("valid", "ok", {});
  const limits = { clientDataJSON: "invalid_client_data", authenticatorData: "rp_id_mismatch", signature: "invalid_signature" };
  for (const [field, code] of Object.entries(limits)) {
    await check(`empty ${field}`, "invalid_structure", { [field]: "" });
    await check(`${field} over the limit`, "invalid_structure", { [field]: "B".repeat(8193) });
    // "B" repeated decodes to flag bytes with user presence and verification off or on, so pad with a valid prefix.
    const longest = field === "authenticatorData" ? m.base64UrlEncode(Uint8Array.from({ length: 6144 }, () => 5)) : "A".repeat(8192);
    await check(`longest ${field}`, code, { [field]: longest });
    await check(`${field} not base64url`, field === "authenticatorData" ? "invalid_authenticator_data" : code, { [field]: "!" });
  }
  for (const [name, text, want] of [["null", "null", "invalid_client_data"], ["number", "5", "invalid_client_data"], ["text", '"x"', "invalid_client_data"]] as const) await check(`client data ${name}`, want, { clientDataJSON: segment(text) });
  const signed = Uint8Array.from([...m.base64UrlDecode(good.authenticatorData)!, ...(await m.sha256(m.base64UrlDecode(good.clientDataJSON)!))]);
  let raw = await signRaw(key, signed);
  while (raw[0] === 0x30) raw = await signRaw(key, signed);
  const signature = m.base64UrlEncode(raw);
  await check("raw signature", "invalid_signature", { signature });
  await check("raw signature when allowed", "ok", { signature }, { allowRawP1363: true });
  await check("rpId only on the assertion", "ok", { rpId: RP_ID }, { expectedRpId: undefined });
  await check("wrong rpId on the assertion", "rp_id_mismatch", { rpId: "evil.test" }, { expectedRpId: undefined });
  await check("pinned rpId beats the assertion's", "ok", { rpId: "evil.test" });
}

/** Whose passkey may sign a root, over the offline and HTTP verifiers. */
export async function rootKeyDoors(o: Oracle): Promise<void> {
  const [holder, other, leaf] = (await newKeys(3)) as [Key, Key, Key];
  const proof = await forgeRoot(holder, rootRequest({ scopes: [TOOL], cnf: { jwk: leaf.jwk } }));
  const { credentialId } = proof.root.webauthn;
  const signed = await m.signHttpRequest({ method: "GET", url: "https://api.example/a" }, proof, leaf.privateKey, { iat: NOW, jti: "k" });
  const pins = { now: NOW, expectedRpId: RP_ID };
  const refused = "root_key_not_enrolled";
  const policies: Readonly<Record<string, readonly [string, unknown]>> = {
    "unset": [refused, {}],
    "opted out": ["ok", { allowUnenrolledRoot: true }],
    "opted out with text": [refused, { allowUnenrolledRoot: "true" }],
    "enrolled": ["ok", { enrolledRootKeys: [holder.jwk] }],
    "enrolled second": ["ok", { enrolledRootKeys: [other.jwk, holder.jwk] }],
    "not enrolled": [refused, { enrolledRootKeys: [other.jwk] }],
    "keys win over the opt-out": [refused, { enrolledRootKeys: [other.jwk], allowUnenrolledRoot: true }],
    "no keys": [refused, { enrolledRootKeys: [] }],
    "same x, other y": [refused, { enrolledRootKeys: [{ ...holder.jwk, y: other.jwk.y }] }],
    "other x, same y": [refused, { enrolledRootKeys: [{ ...holder.jwk, x: other.jwk.x }] }],
    "malformed key first": ["ok", { enrolledRootKeys: [null, holder.jwk] }],
    "a private key": [refused, { enrolledRootKeys: [{ ...holder.jwk, d: holder.jwk.x }] }],
    "not a list": [refused, { enrolledRootKeys: "any" }],
    "null": [refused, { enrolledRootKeys: null }],
    "lookup": ["ok", { enrolledRootKeys: async (r: m.RootKeyLookup) => (r.credentialId === credentialId && r.principal._tag === proof.root.request.principal._tag ? [holder.jwk] : []) }],
    "failed lookup": [refused, { enrolledRootKeys: () => { throw new Error("down"); } }],
  };
  for (const [name, [want, policy]] of Object.entries(policies)) {
    const offline = await m.verifyOfflineProof(proof, { ...pins, requiredScope: TOOL, ...(policy as m.RootKeyPolicy) });
    o.code(`root key ${name}`, offline.ok ? "ok" : offline.code, want);
    const http = await m.verifyHttpRequest({ method: "GET", url: "https://api.example/a", headers: signed.headers }, { ...pins, scopeMapper: () => TOOL, ...(policy as m.RootKeyPolicy) });
    o.code(`root key over http ${name}`, http.ok ? "ok" : http.code, want);
  }
}

export async function proofDoors(o: Oracle): Promise<void> {
  const [holder, leaf, next] = (await newKeys(3)) as [Key, Key, Key];
  const see = async (name: string, want: string, proof: unknown, options: m.VerifyOfflineProofOptions = OPTIONS): Promise<void> => {
    const r = await m.verifyOfflineProof(proof, options);
    o.code(`proof ${name}`, r.ok ? "ok" : r.code, want);
  };
  const request = rootRequest({ scopes: [TOOL], max_depth: 2, cnf: { jwk: leaf.jwk } });
  const good = await forgeRoot(holder, request);
  const root = good.root;
  const wa = root.webauthn;
  await see("valid", "ok", good);
  await see("no rpId", "ok", { ...good, root: { ...root, webauthn: { ...wa, rpId: undefined } } });
  await see("root null", "invalid_structure", { ...good, root: null });
  await see("root text", "invalid_structure", { ...good, root: "x" });
  await see("webauthn null", "invalid_structure", { ...good, root: { ...root, webauthn: null } });
  for (const field of ["credentialId", "authenticatorData", "clientDataJSON", "signature", "rpId"]) await see(`${field} number`, "invalid_structure", { ...good, root: { ...root, webauthn: { ...wa, [field]: 5 } } });
  await see("clock not a number", "expired", good, { ...OPTIONS, now: Number.NaN });
  await see("clock infinite", "expired", good, { ...OPTIONS, now: Number.NEGATIVE_INFINITY });

  // A key the verifier does not know may be a limit the signer relied on, so it is never dropped.
  const extra = { nbf: 1 };
  await see("extra key on the proof", "invalid_structure", { ...good, ...extra });
  await see("extra key on the root", "invalid_structure", { ...good, root: { ...root, ...extra } });
  await see("extra key on webauthn", "invalid_structure", { ...good, root: { ...root, webauthn: { ...wa, ...extra } } });
  await see("extra key on the root key", "invalid_structure", { ...good, root: { ...root, public_key_jwk: { ...root.public_key_jwk, ...extra } } });
  for (const [name, over] of Object.entries({ request: extra, principal: { principal: { ...request.principal, ...extra } }, cnf: { cnf: { jwk: leaf.jwk, ...extra } }, "cnf key": { cnf: { jwk: { ...leaf.jwk, ...extra } } } })) await see(`extra key on the ${name}`, "invalid_structure", await forgeRoot(holder, { ...request, ...over }));

  const terms = { iat: NOW, exp: NOW + 60, max_depth: 1, max_uses: 1, scopes: [TOOL], cnf: { jwk: next.jwk } };
  const link = async (over: Record<string, unknown>, header: unknown = LINK_HEADER): Promise<m.MandateOfflineProof> => (await forgeLink(good, request, leaf, { ...terms, ...over }, header)).proof;
  await see("link", "ok", await link({ principal: { _tag: "session", session_id: "s" } }));
  await see("link with kid", "ok", await link({}, { ...LINK_HEADER, kid: "k" }));
  await see("link iat equal to exp", "ok", await link({ iat: NOW + 60 }));
  for (const [name, over] of Object.entries({ "extra key": extra, "short parent digest": { parent_digest: "x" }, "negative iat": { iat: -1 }, "text exp": { exp: "1" }, "bad principal": { principal: {} }, "extra key on principal": { principal: { _tag: "session", session_id: "s", ...extra } }, "bad cnf": { cnf: {} }, "depth 17": { max_depth: 17 }, "uses 0": { max_uses: 0 } })) await see(`link ${name}`, "invalid_structure", await link(over));
  await see("link extra header", "invalid_structure", await link({}, { ...LINK_HEADER, jku: "https://a.test" }));
  await see("link critical header", "bad_jws", await link({}, { ...LINK_HEADER, crit: ["b64"], b64: false }));

  await see("too many links, before reading them", "depth_exceeded", { ...good, links: ["x", "y", "z"] });
  const first = await forgeLink(good, request, leaf, { ...terms, max_depth: 0 });
  const second = await forgeLink(first.proof, first.payload, next, { ...terms, max_depth: 0 });
  await see("link under a depth 0 link", "depth_exceeded", second.proof);
  const bare = await forgeLink(good, request, leaf, { ...terms, cnf: undefined });
  await see("link under a link with no key", "missing_cnf_jwk", (await forgeLink(bare.proof, bare.payload, next, { ...terms, max_depth: 0 })).proof);
  const direct = "mandate:signer:grant?kind=owner";
  await see("direct-root scope with a link", "direct_root_only", { ...(await forgeRoot(holder, rootRequest({ scopes: [direct] }))), links: ["x"] });
  await see("direct-root scope in a link", "direct_root_only", await link({ scopes: [direct] }));
  await see("required scope not covered", "not_covered", good, { ...OPTIONS, requiredScope: "mandate:tool:call?tool=x" });
  await see("root key of another type", "invalid_public_key", { ...good, root: { ...root, public_key_jwk: { kty: "RSA", n: "AQAB" } } });
  await see("root key null", "invalid_public_key", { ...good, root: { ...root, public_key_jwk: null } });
  await see("required scope covered", "ok", good, { ...OPTIONS, requiredScope: TOOL });
}

export async function popDoors(o: Oracle): Promise<void> {
  const [holder, leaf] = (await newKeys(2)) as [Key, Key];
  const offCurve = { ...leaf.jwk, y: leaf.jwk.x };
  const request = rootRequest({ scopes: ["mandate:http:request?target=url:api.example"], cnf: { jwk: leaf.jwk } });
  const proof = await forgeRoot(holder, request);
  const url = "https://api.example/a";
  const signed = await m.signHttpRequest({ method: "GET", url }, proof, leaf.privateKey, { iat: NOW, jti: "j" });
  const base = { ...OPTIONS, expectedWebAuthnOrigin: ORIGIN };
  const see = async (name: string, want: string, options: m.VerifyHttpRequestOptions = {}, req: Partial<m.HttpRequestLike> = {}): Promise<void> => {
    const r = await m.verifyHttpRequest({ method: "GET", url, headers: signed.headers, ...req }, { ...base, ...options });
    o.code(`pop ${name}`, r.ok ? "ok" : r.code, want);
  };
  const claim = async (name: string, want: string, over: Record<string, unknown>, options: m.VerifyHttpRequestOptions = {}, header: unknown = { alg: "ES256", typ: "mandate-pop+jws" }): Promise<void> => see(name, want, { pop: await forgeJws(leaf, header, { ...signed.payload, ...over }), maxPopHeaderBytes: 20_000, ...options });
  await see("valid", "ok");
  await claim("forged valid", "ok", {});
  for (const over of [{ method: "get" }, { method: 5 }, { method: ["GET"] }, { method: "G" }, { origin: "" }, { origin: 5 }, { origin: "o".repeat(513) }, { path: "a" }, { path: 5 }, { path: `/${"a".repeat(2048)}` }, { query: 5 }, { query: "q".repeat(4097) }, { body_sha256: "x" }, { iat: -1 }, { iat: "1" }, { jti: 5 }, { jti: "" }, { jti: "a b" }, { jti: "j".repeat(129) }, { chain_digest: "x" }, { v: "1" }, { nbf: 1 }]) await claim(json(over), "invalid_pop", over);
  for (const over of [{ origin: "o".repeat(512) }, { path: `/${"a".repeat(2047)}` }, { query: "q".repeat(4096) }]) await claim(`longest ${Object.keys(over)[0]}`, "pop_request_mismatch", over);
  await claim("longest jti", "ok", { jti: "j".repeat(128) });
  await claim("extra header", "invalid_pop", {}, {}, { alg: "ES256", typ: "mandate-pop+jws", jwk: leaf.jwk });
  await claim("critical header", "invalid_pop", {}, {}, { alg: "ES256", typ: "mandate-pop+jws", crit: ["x"] });
  await see("proof as text", "ok", { proof: signed.proofHeader });
  await see("proof as an object", "ok", { proof });
  await see("empty proof text", "missing_proof", { proof: "" });
  await see("blank proof header", "missing_proof", {}, { headers: { ...signed.headers, "X-Mandate-Proof": " " } });
  await see("blank pop", "missing_pop", { pop: " " });
  await see("pop at the size limit", "ok", { maxPopHeaderBytes: signed.pop.length });
  await see("pop over the size limit", "invalid_pop", { maxPopHeaderBytes: signed.pop.length - 1 });
  await see("proof at the size limit", "ok", { maxProofHeaderBytes: signed.proofHeader.length });
  await see("proof over the size limit", "invalid_format", { maxProofHeaderBytes: signed.proofHeader.length - 1 });
  await see("off-curve holder key", "invalid_public_key", { proof: await forgeRoot(holder, { ...request, cnf: { jwk: offCurve } }) });
  await see("no holder key", "missing_cnf_jwk", { proof: await forgeRoot(holder, { ...request, cnf: undefined }) });
  await see("empty body, no hash signed", "ok", {}, { body: "" });
  for (const options of [{ maxPopAgeSeconds: Number.NaN }, { maxPopAgeSeconds: Number.POSITIVE_INFINITY }, { maxPopAgeSeconds: 0 }, { maxClockSkewSeconds: Number.NaN }, { maxClockSkewSeconds: -1 }]) await see(`window ${Object.entries(options)[0]!.join("=")}`, "pop_expired", options);
  await see("negative skew with an old enough token", "pop_expired", { maxClockSkewSeconds: -1, now: NOW + 10 });
  await see("no clock skew allowed", "ok", { maxClockSkewSeconds: 0 });
  for (const [name, mapped] of Object.entries({ number: 5, bearer: "mandate:tool:call?tool=mnd_x", malformed: "x", "not canonical": "mandate:tool:call?tool=a&max_amount=1" })) await see(`mapper returns ${name}`, "scope_mapping_failed", { scopeMapper: () => mapped as string });
  await see("mapper throws", "scope_mapping_failed", { scopeMapper: () => { throw new Error("x"); } });
  await see("mapper asks for nothing", "ok", { scopeMapper: () => null });
  await see("mapper asks for more", "not_covered", { scopeMapper: () => TOOL });
  const odd = "https://api.example/a%20b";
  const oddSigned = await m.signHttpRequest({ method: "GET", url: odd }, proof, leaf.privateKey, { iat: NOW });
  await see("path no scope can name", "not_covered", {}, { url: odd, headers: oddSigned.headers });

  const store = m.createMemoryReplayStore({ maxEntries: 1 });
  await see("first with a store", "ok", { replayStore: store });
  await see("replay", "pop_replayed", { replayStore: store });
  await claim("another nonce at a full store", "pop_replayed", { jti: "j2" }, { replayStore: store });
  await claim("replay in the last fresh second", "pop_replayed", {}, { replayStore: store, now: NOW + 60 });
  const s = m.createMemoryReplayStore({ maxEntries: 2, now: () => 100 });
  o.same("store refuses rather than evicts", [s.consume("a", 110), s.consume("b", 120), s.consume("c", 130), s.consume("a", 110), s.size], [true, true, false, false, 2]);
  o.same("store frees an expired entry", [s.consume("c", 130, 109), s.consume("c", 130, 110), s.consume("a", 140, 110), s.consume("a", 140, 120), s.size], [false, true, false, true, 2]);
  o.same("store refuses junk", [s.consume("", 999, 500), s.consume(5 as unknown as string, 999, 500), s.consume("n", Number.NaN, 500), s.consume("n", 999, Number.NaN)], [false, false, false, false]);
  o.same("store with a broken clock", m.createMemoryReplayStore().consume("n", 999, Number.NaN), false);
  for (const maxEntries of [0, -1, 1.5, Number.NaN]) {
    const loose = m.createMemoryReplayStore({ maxEntries, now: () => 0 });
    o.same(`store size ${maxEntries} falls back to the default`, [1, 2, 3].map((i) => loose.consume(`n${i}`, 9)), [true, true, true]);
  }
}

export async function scopeDoors(o: Oracle): Promise<void> {
  const params = (n: number): string => `mandate:a:b?${Array.from({ length: n }, (_, i) => `k${String.fromCharCode(97 + i)}=1`).join("&")}`;
  const long = (n: number): string => `mandate:a:b?k=${"v".repeat(n - 14)}`;
  for (const [scope, ok] of [[5, false], [null, false], [long(512), true], [long(513), false], ["mandate:a:b:c", false], ["mandate:a", false], ["mandate:a:b?", false], ["mandate:a:b?k", false], ["mandate:a:b?kk", false], ["mandate:a:b?k=", false], ["mandate:a:b?=1", false], ["mandate:a:b?k=1&k=2", false], ["mandate:A:b", false], ["mandate:a:b@0", false], ["mandate:a:b@1", true], ["other:a:b", false], [params(16), true], [params(17), false], ["mandate:a:b?k=*", false], ["mandate:a:b?k=MND_x", false]] as const) o.same(`parseScope ${json(scope)}`, m.parseScope(scope) !== null, ok);
  const part = { domain: "a", action: "b", params: [["k", "1"]] as Array<readonly [string, string]> };
  o.same("printScope", m.printScope({ ...part, params: [["k", "1"], ["a", "2"]] }), "mandate:a:b?a=2&k=1");
  for (const over of [{ domain: "a:b", action: "c" }, { domain: "x" , action: "b?k=1", params: [] }, { action: "b?z=1&k", params: [] }, { params: [["k", "1&z=2"]] }, { params: [["k", "1"], ["k", "1"]] }, { params: [["k&j", "1"]] }, { scheme: "sr:us" as m.MandateScopeScheme }]) await o.throws(`printScope ${json(over)}`, "TypeError", async () => m.printScope({ ...part, ...over } as m.MandateScopeParts));
  o.same("mandateScopeView", [m.mandateScopeView("mandate:a:b?k=1"), m.mandateScopeView("x")], [{ scheme: "mandate", verb: "a:b", params: [["k", "1"]] }, null]);
  o.same("isCanonicalScope", [m.isCanonicalScope("mandate:a:b"), m.isCanonicalScope("mandate:a:b?z=1&a=1"), m.isCanonicalScope(5), m.isCanonicalScope(null)], [true, false, false, false]);

  const T = "2028-02-27T00:00:00Z";
  const U = "2028-02-29T00:00:00Z";
  const ok = (scope: unknown, want: boolean): void => o.same(`registered ${json(scope)}`, m.mandateScopeRegistered(scope, { registry: FUZZ_REGISTRY }), want);
  for (const q of ["n=0", "n=20", `t=${T}/${U}`, "s=a,b", "l=admin", "e=c", "r=path:a"]) ok(`mandate:fuzz:all?${q}`, true);
  for (const q of ["n=21", "n=01", "n=-1", "n=1.0", "n=x", `t=${U}/${T}`, `t=${T}/${T}`, `t=${T}`, "t=2027-02-29T00:00:00Z/2028-02-29T00:00:00Z", "s=b,a", "s=a,a", "s=a,,b", "s=,a", "s=a,", "l=root", "e=d", "r=a", "zz=1"]) ok(`mandate:fuzz:all?${q}`, false);
  ok("mandate:tool:call?max_amount=9007199254740991&tool=a", true);
  ok("mandate:tool:call?max_amount=9007199254740992&tool=a", false);
  ok("mandate:payments:spend?currency=USD&max=0", false);
  ok("mandate:payments:spend?currency=JPY,USD&max=1", false);
  ok("mandate:payments:spend?currency=USD", false);
  ok("mandate:tool:call", false);
  ok("mandate:toString:call", false);
  ok(undefined, false);
  for (const [scope, want] of [["role:tpm@1?work_ref=path:a", true], ["role:tpm?work_ref=path:a", false], ["role:tpm@9?work_ref=path:a", false], ["work:admin@1?work_ref=path:a", false], ["fuzz:either?a=1&c=x", true], ["fuzz:either?b=q&c=x", true], ["fuzz:either?a=1&b=q&c=x", false], ["fuzz:either?c=x", false]] as const) ok(`mandate:${scope}`, want);

  const role = (work_ref: string): m.MandateRegistryEntry => ({ ...FUZZ_REGISTRY["role:tpm"]!, role: { versions: { "1": ["tool:call", "git:push"] } }, template: `${work_ref} {version} {work_ref}` });
  const registry = { ...FUZZ_REGISTRY, "role:a": role("a"), "role:b": role("b"), "git:push": { ...FUZZ_REGISTRY["git:push"]!, params: { work_ref: { type: "ref", required: true } } as const } };
  const by = (child: string, want: boolean): void => o.same(`role covers ${child}`, m.narrows(["mandate:role:a@1?work_ref=path:a"], `mandate:${child}`, { registry }), want);
  by("tool:call?tool=x&work_ref=path:a/b", true);
  by("tool:call?tool=x", false);
  by("tool:call?tool=x&work_ref=path:b", false);
  by("role:a@1?work_ref=path:a", true);
  by("role:b@1?work_ref=path:a", false);
  by("git:push?work_ref=path:a", false);
  o.same("narrowsAll of nothing", m.narrowsAll([TOOL], []), false);

  const refs = { "github:a": true, "github:a/b": true, "github:a/b/pull/1": true, "github:a/b/issues/1": true, "github:a/b/ref/main": true, "github:-a/b": false, "github:a/-b": false, "github:a/b/pull/x": false, "github:a/b/issues/x": false, "github:a/b/ref/-x": false, "github:a/b/foo/1": false, "github:-a/b/pull/1": false, "github:a/-b/pull/1": false, "path:mnd_x": false, "path:/a": false, "path:a/": false, "path:": false, "path:a//b": false, "card:a/./b": false, "card:a/../b": false, "card:1/A": true, [`path:${"a".repeat(251)}`]: true, [`path:${"a".repeat(252)}`]: false, "": false };
  for (const [ref, want] of Object.entries(refs)) o.same(`parseRef ${json(ref)}`, m.parseRef(ref) !== null, want);
  o.same("linear kinds", ["linear:ABC-1", "linear:project/a", "linear:initiative/a"].map((r) => m.parseRef(r)?.kind), ["item", "project", "initiative"]);
  const [item, project, initiative] = ["linear:ABC-1", "linear:project/a", "linear:initiative/a"] as const;
  const yes = (p: string, c: string): boolean => m.refContains(p, c, () => true);
  o.same("linear ranks", [yes(initiative, project), yes(project, item), yes(item, "linear:ABC-2"), yes(project, initiative), yes(item, project), yes(project, "linear:project/b"), yes(initiative, "linear:initiative/b")], [true, true, true, false, false, false, false]);
  o.same("refContains of junk", [m.refContains(null, project, () => true), m.refContains(project, "x", () => true), m.refContains("path:a/b", "path:a")], [false, false, false]);
}

export async function ledgerDoors(o: Oracle): Promise<void> {
  const budget = { mandate_id: "a", scope: "s", max: 10 };
  const plan = { scope: "x", amount: 4, exp: NOW + 100, budgets: [budget] };
  const code = (r: m.SpendLedgerResult): string => (r._tag === "refused" ? r.code : r._tag);
  for (const [name, store] of [["memory", m.createMemorySpendStore()], ["sqlite", m.createSqlSpendStore(sqliteStorage())]] as const) {
    const ledger = m.createSpendLedger({ store, now: () => NOW });
    const reserve = (over: Record<string, unknown>, key = "k"): string => code(ledger.reserve({ plan: { ...plan, ...over }, idempotency_key: key }));
    o.code(`${name} cap of zero`, reserve({ budgets: [{ ...budget, mandate_id: "z", max: 0 }] }), "invalid_spend");
    o.code(`${name} plan at exp`, reserve({ exp: NOW }), "expired");
    o.code(`${name} plan one second before exp`, reserve({ exp: NOW + 1 }), "held");
    o.code(`${name} retry with another scope`, reserve({ scope: "y" }), "idempotency_conflict");
    o.code(`${name} retry with another amount`, reserve({ amount: 3 }), "idempotency_conflict");
    const second = ledger.reserve({ plan, idempotency_key: "k2" });
    // A revocation written straight to the store, as another writer would, still stops the capture.
    store.transaction(() => store.markRevoked("a", NOW));
    o.code(`${name} capture after an outside revocation`, code(ledger.capture({ hold_id: second._tag === "held" ? second.hold.hold_id : "" })), "revoked");
    o.same(`${name} an outer throw undoes the reserve`, (() => {
      try {
        store.transaction(() => {
          reserve({ budgets: [{ ...budget, mandate_id: "t" }] }, "t");
          throw new Error("later step");
        });
      } catch { /* expected */ }
      return ledger.balance("t", "s") ?? null;
    })(), null);
  }
  const vary = { type: "int", required: false, min: 0, max: 100 } as const;
  const registry = { ...FUZZ_REGISTRY, "x:spend": { ...FUZZ_REGISTRY["payments:spend"]!, params: { max: vary } }, "x:words": { ...FUZZ_REGISTRY["payments:spend"]!, params: { max: { type: "enum", required: false } } as const } };
  const planOf = (scope: string, scopes: ReadonlyArray<string>): m.SpendPlan | null => m.planSpend([{ id: "a", exp: NOW, scopes }], scope, { registry });
  o.same("plan of zero", planOf("mandate:x:spend?max=0", ["mandate:x:spend?max=5"]), null);
  o.same("plan with no amount", planOf("mandate:x:spend", ["mandate:x:spend"]), null);
  o.same("plan of a max that is not a number", planOf("mandate:x:words?max=5", ["mandate:x:words?max=5"]), null);
  o.same("plan under an uncapped scope", planOf("mandate:x:spend?max=5", ["mandate:x:spend"]), null);
}

export async function lifecycleDoors(o: Oracle): Promise<void> {
  const [key, stranger] = (await newKeys(2)) as [Key, Key];
  const tag = (r: { readonly _tag: string }): string => ("code" in r ? String(r.code) : r._tag);
  o.same("a plain-http sign url is fine without events", typeof createMemoryAuthority({ signUrlBase: "http://localhost/x" }).mintRoot, "function");
  o.same("an https sign url is fine with events", typeof createMemoryAuthority({ onEvent: () => undefined }).mintRoot, "function");

  const clock = { now: NOW };
  let during: () => Promise<unknown> = async () => undefined;
  const authority = createMemoryAuthority({ now: () => clock.now, verifyAssertion: async () => { const run = during; during = async () => undefined; await run(); return true; } });
  const signer = { _tag: "member", member_id: "m1" } as const;
  const open = () => authority.createRequest({ terms: { exp: NOW + 9000, max_depth: 0, max_uses: 1, scopes: [TOOL] }, ttl_seconds: 60 });
  const assertionOf = async (id: string, by: Key): Promise<m.WebAuthnAssertion> => {
    const view = authority.listRequests().find((r) => r.request_id === id)!;
    const wa = await forgeAssertion(by, { authData: await authDataFor(RP_ID, 5), clientData: clientDataFor(await m.rootRequestDigest(m.mandateRootRequestOf(view, signer))) });
    return { credential_id: "Yw", client_data_json: wa.clientDataJSON, authenticator_data: wa.authenticatorData, signature: wa.signature };
  };
  const sign = async (id: string): Promise<string> => tag(await authority.signRequest(id, signer, await assertionOf(id, key)));
  // The request changes while the signature is being checked.
  const lapses = await open();
  during = async () => { clock.now += 60; };
  o.code("request lapses during verification", await sign(lapses.request_id), "request_expired");
  const claimed = await open();
  during = async () => { await sign(claimed.request_id); await authority.claimRequest(claimed.request_id, claimed.claim_token); };
  o.code("request claimed during verification", await sign(claimed.request_id), "already_claimed");

  // A finished request answers with its state, whoever asks.
  const strict = createMemoryAuthority({ now: () => clock.now, rpId: RP_ID });
  strict.registerPasskey("Yw", key.jwk);
  const make = () => strict.createRequest({ terms: { exp: NOW + 9000, max_depth: 0, max_uses: 1, scopes: [TOOL] }, ttl_seconds: 60 });
  const signAs = async (id: string, by: Key): Promise<string> => {
    const view = strict.listRequests().find((r) => r.request_id === id)!;
    const wa = await forgeAssertion(by, { authData: await authDataFor(RP_ID, 5), clientData: clientDataFor(await m.rootRequestDigest(m.mandateRootRequestOf(view, signer))) });
    return tag(await strict.signRequest(id, signer, { credential_id: "Yw", client_data_json: wa.clientDataJSON, authenticator_data: wa.authenticatorData, signature: wa.signature }));
  };
  const a = await make();
  o.code("signed", await signAs(a.request_id, key), "signed");
  o.code("signed, then a stranger", await signAs(a.request_id, stranger), "already_signed");
  await strict.claimRequest(a.request_id, a.claim_token);
  o.code("claimed, then a stranger", await signAs(a.request_id, stranger), "already_claimed");
  const b = await make();
  clock.now += 60;
  o.code("expired, then a stranger", await signAs(b.request_id, stranger), "request_expired");

  const buyer = createMemoryAuthority({ now: () => NOW, registry: FUZZ_REGISTRY, verifyAssertion: () => true });
  const request = rootRequest({ scopes: ["mandate:payments:spend?currency=USD&max=10"], max_uses: 1 });
  const wa = await forgeAssertion(key, { authData: await authDataFor(RP_ID, 5), clientData: clientDataFor(await m.rootRequestDigest(request)) });
  const minted = await buyer.mintRoot({ request, assertion: { credential_id: "Yw", client_data_json: wa.clientDataJSON, authenticator_data: wa.authenticatorData, signature: wa.signature } });
  if (minted._tag !== "minted") throw new Error("setup refused");
  const buy = async (): Promise<string> => tag(await buyer.reserveSpend({ handle: minted.handle, session: "s", scope: request.scopes[0]!, idempotency_key: "k" }));
  o.same("the retry of a last purchase still answers", [await buy(), await buy()], ["held", "held"]);

  // `RegExp.test` turns a one-element array into its text, so the type is checked first.
  const digest = await m.rootRequestDigest(request);
  const ulid = "01J00000000000000000000001";
  const stamp = { id: ulid, use_id: ulid, root_id: ulid, scope: TOOL, chain_digest: digest, attestation: "a.b.c" };
  o.same("arrays are not text", [m.isMandateDigest([digest]), m.isMandateStamp({ ...stamp, attestation: ["a.b.c"] }), m.isMandateSessionId(["s"]), m.isMandateMemberPrincipal({ _tag: "member", member_id: ["m"] })], [false, false, false, false]);
  o.same("cnf with a malformed key", m.isMandateCnf({ jwk: { ...key.jwk, x: "x" } }), false);
  const extra = { nbf: 1 };
  const jwk = key.jwk;
  const terms = { exp: NOW, max_depth: 0, max_uses: 1, scopes: [TOOL] };
  o.same("undeclared keys", [
    m.isMandateStamp({ ...stamp, ...extra }), m.isMandateRequestTerms({ ...terms, ...extra }), m.isMandateChildTerms({ ...terms, principal: signer, ...extra }), m.isMandateRootRequest({ ...request, ...extra }), m.isMandateCnf({ jwk, ...extra }), m.isMandateCnf({ jwk: { ...jwk, ...extra } }),
    m.isMandatePrincipal({ ...signer, ...extra }), m.isMandatePrincipal({ _tag: "session", session_id: "s", ...extra }), m.isWebAuthnAssertion({ credential_id: "a", client_data_json: "a", authenticator_data: "a", signature: "a", ...extra }),
  ], Array(9).fill(false));
  const set = async (keys: unknown): Promise<unknown> => {
    const r = await m.verifyMandateStamp({ ...stamp, attestation: await forgeJws(key, { alg: "ES256", kid: "k", typ: "mandate-use+jws" }, { use_id: ulid, mandate_id: ulid, root_id: ulid, scope: TOOL, chain_digest: digest, iat: NOW }) }, { keys });
    return r.verified ? "verified" : r.reason;
  };
  o.same("key sets with junk entries", [await set(5), await set([null, 5, { ...jwk, kid: "k" }]), await set([null])], ["unknown_key", "verified", "unknown_key"]);

  const statement = { a: 1 };
  const root = { payload: statement, statement_sha256: await m.sha256Hex(m.canonicalJson(statement)), public_key_jwk: jwk, webauthn: { credentialId: "Yw", ...(await forgeAssertion(key, { authData: await authDataFor(RP_ID, 5), clientData: clientDataFor(await m.sha256Base64Url(m.canonicalJson(statement))) })) } };
  const bundle = { version: "mandate-offline-proof@1", root };
  const child = { jws: await forgeJws(key, { alg: "ES256" }, { parent_digest: await m.sha256Hex(m.canonicalJson(root)), statement_sha256: root.statement_sha256 }), public_key_jwk: jwk };
  const see = async (b: unknown): Promise<string> => { const r = await m.verifyAttestationBundle(b, { expectedRpId: RP_ID }); return r.ok ? "ok" : r.code; };
  o.same("attestation without rpId", [await see(bundle), await see({ ...bundle, child_attestation: child })], ["ok", "ok"]);
  const rsa = { kty: "RSA", n: "AQAB" };
  o.same("attestation keys of another type", [await see({ ...bundle, root: { ...root, public_key_jwk: rsa } }), await see({ ...bundle, child_attestation: { ...child, public_key_jwk: rsa } })], ["invalid_public_key", "invalid_public_key"]);
  o.same("undeclared keys on an attestation", [
    await see({ ...bundle, ...extra }), await see({ ...bundle, root: { ...root, ...extra } }), await see({ ...bundle, root: { ...root, webauthn: { ...root.webauthn, ...extra } } }), await see({ ...bundle, root: { ...root, public_key_jwk: { ...jwk, ...extra } } }),
    await see({ ...bundle, child_attestation: { ...child, ...extra } }), await see({ ...bundle, child_attestation: { ...child, public_key_jwk: { ...jwk, ...extra } } }),
  ], Array(6).fill("invalid_structure"));
}
