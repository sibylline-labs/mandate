/** Delegation chains with one thing wrong, and token-class confusion, for `fuzz:wire-pop`. */

import {
  base64UrlDecode,
  base64UrlEncode,
  canonicalJson,
  MANDATE_MAX_DEPTH,
  mandateChainDigest,
  rootRequestDigest,
  sha256Base64Url,
  sha256Hex,
  type MandateOfflineProof,
  type MandateRootRequest,
} from "../../../packages/core/dist/index.js";
import type { SeededCase } from "./crypto-corpus.js";
import { authDataFor, clientDataFor, forgeAssertion, forgeJws, forgeLink, forgeRoot, LINK_HEADER, NOW, ORIGIN, rootRequest, RP_ID, segment, type Key } from "./forge.js";
import { createRng, type Rng } from "./prng.js";

const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const OPTIONS = { expectedRpId: RP_ID, expectedOrigin: ORIGIN, now: NOW, allowUnenrolledRoot: true };
const tool = (amount: number): string => `mandate:tool:call?max_amount=${amount}&tool=pay`;

interface Chain {
  readonly proof: MandateOfflineProof;
  /** Root request first, then each link payload. */
  readonly payloads: ReadonlyArray<Record<string, unknown>>;
  /** `keys[i]` signs what hop `i` delegates. */
  readonly keys: ReadonlyArray<Key>;
}

async function buildChain(rng: Rng, pool: ReadonlyArray<Key>, hops: number, spare = rng.int(0, 2)): Promise<Chain> {
  const keys = Array.from({ length: hops + 1 }, () => rng.pick(pool));
  const top = Math.min(MANDATE_MAX_DEPTH, hops + spare);
  let amount = rng.int(500, 1000);
  const request = rootRequest({ scopes: [tool(amount)], max_depth: top, cnf: { jwk: keys[0]!.jwk }, request_id: `req-${rng.int(0, 1e9)}` });
  let proof = await forgeRoot(rng.pick(pool), request);
  const payloads: Array<Record<string, unknown>> = [request as unknown as Record<string, unknown>];
  for (let i = 1; i <= hops; i += 1) {
    amount -= rng.int(0, 20);
    const link = await forgeLink(proof, payloads.at(-1), keys[i - 1]!, {
      iat: NOW - 30, exp: NOW + 3600 - i, max_depth: top - i, max_uses: 1000 - i, scopes: [tool(amount)], cnf: { jwk: keys[i]!.jwk },
    });
    proof = link.proof;
    payloads.push(link.payload);
  }
  return { proof, payloads, keys };
}

async function digestOf({ payloads }: Chain): Promise<string> {
  const [request, ...links] = payloads;
  return mandateChainDigest([await rootRequestDigest(request as unknown as MandateRootRequest), ...(await Promise.all(links.map((p) => sha256Base64Url(canonicalJson(p)))))]);
}

/** Replace `(r, s)` by `(r, n - s)`. The signature stays valid and its bytes change. */
function mirrorSignature(jws: string): string {
  const [h, p, sig] = jws.split(".") as [string, string, string];
  const bytes = base64UrlDecode(sig)!;
  const s = [...bytes.subarray(32)].reduce((n, b) => (n << 8n) | BigInt(b), 0n);
  const mirrored = (N - s).toString(16).padStart(64, "0").match(/../g)!.map((x) => Number.parseInt(x, 16));
  bytes.set(mirrored, 32);
  return `${h}.${p}.${base64UrlEncode(bytes)}`;
}

type Broken = readonly [id: string, want: string, proof: unknown, options?: Record<string, unknown>];

/** Append one more link whose terms are `over` on top of a valid narrowing. */
async function extend(chain: Chain, over: Record<string, unknown>, signer = chain.keys.at(-1)!, header: unknown = LINK_HEADER): Promise<MandateOfflineProof> {
  const parent = chain.payloads.at(-1)!;
  const terms = { iat: NOW - 10, exp: parent.exp, max_depth: (parent.max_depth as number) - 1, max_uses: parent.max_uses, scopes: parent.scopes, ...over };
  return (await forgeLink(chain.proof, parent, signer, terms, header)).proof;
}

async function breakChain(rng: Rng, pool: ReadonlyArray<Key>, chain: Chain): Promise<Broken> {
  const { proof, payloads } = chain;
  const leaf = payloads.at(-1)!;
  const links = [...proof.links];
  const outsider = pool.find((k) => k.jwk.x !== chain.keys.at(-1)!.jwk.x)!;
  const at = rng.int(0, links.length - 1);
  const raw = (over: string): string => `${canonicalJson({ iat: NOW, exp: leaf.exp, max_depth: (leaf.max_depth as number) - 1, scopes: leaf.scopes }).slice(0, -1)},${over}}`;
  const options: ReadonlyArray<() => Promise<Broken>> = [
    async () => ["depth equal to parent", "widened", await extend(chain, { max_depth: leaf.max_depth })],
    async () => ["exp one second later", "widened", await extend(chain, { exp: (leaf.exp as number) + 1 })],
    async () => ["one use more", "widened", await extend(chain, { max_uses: (leaf.max_uses as number) + 1 })],
    async () => ["wider scope", "widened", await extend(chain, { scopes: [tool(1001)] })],
    async () => ["extra scope", "widened", await extend(chain, { scopes: [...(leaf.scopes as Array<string>), "mandate:tool:call?tool=other"] })],
    async () => ["unregistered scope", "scope_unregistered", await extend(chain, { scopes: ["mandate:nope:nope"] })],
    async () => ["direct-root-only scope", "direct_root_only", await extend(chain, { scopes: ["mandate:signer:grant?kind=owner"] })],
    async () => ["iat after exp", "invalid_structure", await extend(chain, { iat: (leaf.exp as number) + 1 })],
    async () => ["no scopes", "invalid_structure", await extend(chain, { scopes: [] })],
    async () => ["zero uses", "invalid_structure", await extend(chain, { max_uses: 0 })],
    async () => ["negative depth", "invalid_structure", await extend(chain, { max_depth: -1 })],
    async () => ["fractional exp", "invalid_structure", await extend(chain, { exp: (leaf.exp as number) - 0.5 })],
    async () => ["private key in cnf", "invalid_structure", await extend(chain, { cnf: { jwk: { ...outsider.jwk, d: outsider.jwk.x } } })],
    async () => ["signed by an outsider", "invalid_signature", await extend(chain, {}, outsider)],
    async () => ["wrong parent digest", "chain_link_broken", await extend(chain, { parent_digest: await sha256Base64Url("other") })],
    async () => ["typ of another class", "unsupported_alg", await extend(chain, {}, undefined, { alg: "ES256", typ: "mandate-pop+jws" })],
    async () => ["no typ", "unsupported_alg", await extend(chain, {}, undefined, { alg: "ES256" })],
    async () => ["typ in capitals", "unsupported_alg", await extend(chain, {}, undefined, { alg: "ES256", typ: "MANDATE-LINK+JWS" })],
    async () => ["alg none", "unsupported_alg", await extend(chain, {}, undefined, { alg: "none", typ: LINK_HEADER.typ })],
    async () => ["alg HS256", "unsupported_alg", await extend(chain, {}, undefined, { alg: "HS256", typ: LINK_HEADER.typ })],
    async () => ["alg es256", "unsupported_alg", await extend(chain, {}, undefined, { alg: "es256", typ: LINK_HEADER.typ })],
    async () => ["attacker key in header", "refused", await extend(chain, {}, outsider, { ...LINK_HEADER, jwk: outsider.jwk })],
    async () => ["attacker key url in header", "refused", await extend(chain, {}, outsider, { ...LINK_HEADER, jku: "https://evil.test/jwks.json", x5c: ["MIIB"], kid: "1" })],
    // Last member wins in every JSON parser used here, and the digest covers the parsed value.
    async () => ["duplicate max_uses, last wider", "widened", { ...proof, links: [...links, await forgeJws(chain.keys.at(-1)!, LINK_HEADER, raw(`"parent_digest":${JSON.stringify(await sha256Base64Url(canonicalJson(leaf)))},"max_uses":1,"max_uses":9999`))] }],
    async () => ["duplicate alg, last none", "unsupported_alg", await extend(chain, {}, undefined, `{"alg":"ES256","typ":"${LINK_HEADER.typ}","alg":"none"}`)],
    async () => ["nested payload", "refused", { ...proof, links: [...links, `${segment(LINK_HEADER)}.${segment('{"a":'.repeat(1000) + "1" + "}".repeat(1000))}.${"A".repeat(86)}`] }],
    async () => ["oversized link", "bad_jws", { ...proof, links: [...links, `${segment(LINK_HEADER)}.${"A".repeat(9000)}.${"A".repeat(86)}`] }],
    async () => ["link is not a string", "bad_jws", { ...proof, links: [...links, rng.pick([null, 1, {}, [], true])] }],
    async () => ["now at leaf exp", "expired", proof, { now: leaf.exp }],
    async () => ["link removed", links.length === 1 ? "ok" : at === links.length - 1 ? "ok" : "refused", { ...proof, links: links.filter((_, i) => i !== at) }],
    async () => ["link repeated", "refused", { ...proof, links: [...links.slice(0, at + 1), ...links.slice(at)] }],
    async () => ["links reversed", links.length < 2 ? "ok" : "refused", { ...proof, links: links.reverse() }],
    async () => {
      // Same holder key, same terms, different root request: the link must not move across.
      const other = await forgeRoot(pool[0]!, { ...payloads[0], request_id: "another" });
      return ["links spliced onto another root", "chain_link_broken", { ...other, links: proof.links }];
    },
    async () => ["tampered root", "challenge_mismatch", { ...proof, root: { ...proof.root, request: { ...proof.root.request, max_uses: 9999 } } }],
    async () => ["root key replaced", "invalid_signature", { ...proof, root: { ...proof.root, public_key_jwk: pool.find((k) => k.jwk.x !== proof.root.public_key_jwk.x)!.jwk } }],
  ];
  return rng.pick(options)();
}

export async function chainCase(seed: number, pool: ReadonlyArray<Key>): Promise<ReadonlyArray<SeededCase>> {
  const rng = createRng(seed);
  const hops = rng.chance(0.05) ? rng.int(9, MANDATE_MAX_DEPTH - 1) : rng.int(1, 8);
  const chain = await buildChain(rng, pool, hops, 2);
  const digest = await digestOf(chain);
  const [id, want, proof, over] = await breakChain(rng, pool, chain);
  const item = (name: string, p: unknown, w: string, o: Record<string, unknown> = {}): SeededCase => ({ id: `chain/${name}`, seed, kind: "proof", input: { proof: p, options: { ...OPTIONS, ...o } }, want: w });
  const at = rng.int(0, hops - 1);
  const mirrored = { ...chain.proof, links: chain.proof.links.map((l, i) => (i === at ? mirrorSignature(l) : l)) };
  return [
    item(`valid depth ${hops}`, chain.proof, `ok:${digest}`),
    item("one second before leaf exp", chain.proof, `ok:${digest}`, { now: (chain.payloads.at(-1)!.exp as number) - 1 }),
    // A mirrored signature must not give the chain a second identity.
    item("mirrored link signature", mirrored, `ok:${digest}`),
    item(id, proof, want, over),
  ];
}

/** Root-level structure and bounds, independent of any seed. */
export async function rootCases(pool: ReadonlyArray<Key>): Promise<Array<SeededCase>> {
  const holder = pool[0]!;
  const request = rootRequest({ scopes: [tool(10)] });
  const good = await forgeRoot(holder, request);
  const item = (id: string, proof: unknown, want: string, options: Record<string, unknown> = {}): SeededCase => ({ id: `root/${id}`, kind: "proof", input: { proof, options: { ...OPTIONS, ...options } }, want });
  const signed = async (over: Record<string, unknown>): Promise<MandateOfflineProof> => forgeRoot(holder, { ...request, ...over });
  const deep = JSON.parse("[".repeat(3000) + "]".repeat(3000)) as unknown;
  const bounds: ReadonlyArray<readonly [string, Record<string, unknown>, string]> = [
    ["maximum depth", { max_depth: MANDATE_MAX_DEPTH }, "ok"],
    ["depth over maximum", { max_depth: MANDATE_MAX_DEPTH + 1 }, "invalid_structure"],
    ["maximum uses", { max_uses: 10_000 }, "ok"],
    ["uses over maximum", { max_uses: 10_001 }, "invalid_structure"],
    ["uses as string", { max_uses: "5" }, "invalid_structure"],
    ["iat equals exp", { iat: NOW + 3600 }, "ok"],
    ["iat after exp", { iat: NOW + 3601 }, "invalid_structure"],
    ["exp now", { exp: NOW }, "expired"],
    ["16 scopes", { scopes: Array.from({ length: 16 }, (_, i) => tool(i)) }, "ok"],
    ["17 scopes", { scopes: Array.from({ length: 17 }, (_, i) => tool(i)) }, "invalid_structure"],
    ["nested scopes", { scopes: [deep] }, "invalid_structure"],
    ["agent principal", { principal: { _tag: "session", session_id: "s" } }, "invalid_structure"],
    ["bearer in scope", { scopes: ["mandate:tool:call?tool=mnd_x"] }, "invalid_structure"],
    ["direct root verb", { scopes: ["mandate:signer:grant?kind=owner"] }, "ok"],
    ["direct root verb that can delegate", { scopes: ["mandate:signer:grant?kind=owner"], max_depth: 1 }, "direct_root_only"],
  ];
  const link = (await forgeLink(good, request, holder, { iat: NOW, exp: NOW + 1, max_depth: 0, max_uses: 1, scopes: [tool(1)] })).proof;
  return [
    ...(await Promise.all(bounds.map(async ([id, over, want]) => item(id, await signed(over), want)))),
    item("link under depth 0", link, "depth_exceeded"),
    item("link with no cnf", (await forgeLink(await signed({ max_depth: 1 }), { ...request, max_depth: 1 }, holder, { iat: NOW, exp: NOW + 1, max_depth: 0, max_uses: 1, scopes: [tool(1)] })).proof, "missing_cnf_jwk"),
    ...[null, [], "x", 1, {}, { version: "mandate-proof@2" }, deep].map((p, i) => item(`not a proof ${i}`, p, "invalid_format")),
    item("links missing", { ...good, links: undefined }, "invalid_structure"),
    item("nested request", { ...good, root: { ...good.root, request: deep } }, "invalid_structure"),
    item("nested key", { ...good, root: { ...good.root, public_key_jwk: deep } }, "invalid_public_key"),
    item("now is not a number", good, "expired", { now: null }),
  ];
}

/**
 * Tokens of every class, all signed by one key and each valid where it belongs, shown to every other verifier.
 * One key in all roles is the worst case: only the token's own content can tell the classes apart.
 */
export async function confusionCases(key: Key): Promise<Array<SeededCase>> {
  const jwk = { ...key.jwk, kid: "k1" };
  const id = "01J00000000000000000000001";
  const request = rootRequest({ scopes: [tool(10), "mandate:http:request?target=url:api.example"], max_depth: 1, cnf: { jwk: key.jwk } });
  const proof = await forgeRoot(key, request);
  const digest = await mandateChainDigest([await rootRequestDigest(request)]);
  const statement = { hello: "world" };
  const legacyRoot = {
    payload: statement,
    statement_sha256: await sha256Hex(canonicalJson(statement)),
    public_key_jwk: key.jwk,
    webauthn: { credentialId: "Yw", rpId: RP_ID, ...(await forgeAssertion(key, { authData: await authDataFor(RP_ID, 5), clientData: clientDataFor(await sha256Base64Url(canonicalJson(statement))) })) },
  };
  const receiptFields = {
    version: "mandate-card-receipt@1", authorization_id: "a", code: "expired", response_code: "54", amount_cents: 100, currency: "USD", mcc: "5411", merchant: null, merchant_name: null,
    root_id: null, chain_digest: null, covered_by: null, hold_expires_at: null, iat: NOW, statement: `Declined 1.00 USD (category 5411) on ${new Date(NOW * 1000).toISOString().replace(".000Z", "Z")}: the mandate has expired.`,
  };
  const use = { use_id: id, mandate_id: id, root_id: id, scope: tool(1), chain_digest: digest };
  const tokens = {
    link: await forgeJws(key, { ...LINK_HEADER, kid: "k1" }, { parent_digest: await sha256Base64Url(canonicalJson(request)), iat: NOW, exp: NOW + 60, max_depth: 0, max_uses: 1, scopes: [tool(1)] }),
    pop: await forgeJws(key, { alg: "ES256", typ: "mandate-pop+jws", kid: "k1" }, { v: 1, method: "GET", origin: "https://api.example", path: "/a", query: "", iat: NOW, jti: "j1", chain_digest: digest }),
    use: await forgeJws(key, { alg: "ES256", typ: "mandate-use+jws", kid: "k1" }, { ...use, iat: NOW }),
    receipt: await forgeJws(key, { alg: "ES256", typ: "mandate-card-receipt+jws", kid: "k1" }, receiptFields),
    attestation: await forgeJws(key, { alg: "ES256", kid: "k1" }, { parent_digest: await sha256Hex(canonicalJson(legacyRoot)), statement_sha256: legacyRoot.statement_sha256 }),
  };
  const doors: Record<keyof typeof tokens, (jws: string) => Pick<SeededCase, "kind" | "input">> = {
    link: (jws) => ({ kind: "proof", input: { proof: { ...proof, links: [jws] }, options: OPTIONS } }),
    pop: (jws) => ({ kind: "http", input: { request: { method: "GET", url: "https://api.example/a" }, options: { proof, pop: jws, now: NOW, expectedRpId: RP_ID, allowUnenrolledRoot: true } } }),
    use: (jws) => ({ kind: "stamp", input: { stamp: { id, use_id: id, root_id: id, scope: tool(1), chain_digest: digest, attestation: jws }, jwks: { keys: [jwk] } } }),
    receipt: (jws) => ({ kind: "receipt", input: { jws, jwk: key.jwk } }),
    attestation: (jws) => ({ kind: "attestation", input: { bundle: { version: "mandate-offline-proof@1", root: legacyRoot, child_attestation: { jws, public_key_jwk: key.jwk } }, options: { expectedRpId: RP_ID, expectedOrigin: ORIGIN } } }),
  };
  return Object.entries(doors).flatMap(([door, open]) =>
    Object.entries(tokens).map(([token, jws]) => ({ id: `confusion/${token} token at the ${door} verifier`, ...open(jws), want: door === token ? "ok" : "refused" })),
  );
}
