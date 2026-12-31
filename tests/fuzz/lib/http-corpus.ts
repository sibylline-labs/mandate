/** A signed HTTP request, and what a proxy, an attacker, or a clock can do to it before it is verified. */

import { canonicalJson, sha256Base64Url, signHttpRequest, type MandateOfflineProof } from "../../../packages/core/dist/index.js";
import type { SeededCase } from "./crypto-corpus.js";
import { forgeJws, forgeRoot, NOW, ORIGIN, rootRequest, RP_ID, type Key } from "./forge.js";
import { createRng } from "./prng.js";

const URL_SIGNED = "https://api.example/v1/a?x=1&y=2";
const BODY = '{"amount":100}';
const OPTIONS = { now: NOW, expectedRpId: RP_ID, expectedWebAuthnOrigin: ORIGIN, allowUnenrolledRoot: true };

/** `ok` rows are spellings that every URL parser reads as the signed URL. */
const URLS: ReadonlyArray<readonly [url: string, want: string]> = [
  [URL_SIGNED, "ok"],
  ["https://api.example:443/v1/a?x=1&y=2", "ok"],
  ["https://API.example/v1/a?x=1&y=2", "ok"],
  ["https://api.example/v1/a?x=1&y=2#frag", "ok"],
  ["https://api.example/v1/b/../a?x=1&y=2", "ok"],
  ["https://api.example/v1/./a?x=1&y=2", "ok"],
  ["https://api.example/v1/b/%2e%2e/a?x=1&y=2", "ok"],
  ["https://api.example\\v1\\a?x=1&y=2", "ok"],
  ["https://api.example/v1/../admin?x=1&y=2", "pop_request_mismatch"],
  ["https://api.example/v1/a/%2e%2e/admin?x=1&y=2", "pop_request_mismatch"],
  ["https://api.example/v1/a/..%2fadmin?x=1&y=2", "pop_request_mismatch"],
  ["https://api.example/v1/a/?x=1&y=2", "pop_request_mismatch"],
  ["https://api.example/v1//a?x=1&y=2", "pop_request_mismatch"],
  ["https://api.example/v1/%61?x=1&y=2", "pop_request_mismatch"],
  ["https://api.example/V1/a?x=1&y=2", "pop_request_mismatch"],
  ["https://api.example/v1/a;b?x=1&y=2", "pop_request_mismatch"],
  ["https://api.example/v1/a?y=2&x=1", "pop_request_mismatch"],
  ["https://api.example/v1/a?x=1&y=2&x=3", "pop_request_mismatch"],
  ["https://api.example/v1/a?x=1&y=2&", "pop_request_mismatch"],
  ["https://api.example/v1/a?x=1;y=2", "pop_request_mismatch"],
  ["https://api.example/v1/a?x=%31&y=2", "pop_request_mismatch"],
  ["https://api.example/v1/a?x=1", "pop_request_mismatch"],
  ["https://api.example/v1/a", "pop_request_mismatch"],
  ["http://api.example/v1/a?x=1&y=2", "pop_request_mismatch"],
  ["https://api.example:8443/v1/a?x=1&y=2", "pop_request_mismatch"],
  ["https://api.example./v1/a?x=1&y=2", "pop_request_mismatch"],
  ["https://evil.test/v1/a?x=1&y=2", "pop_request_mismatch"],
  ["https://user@api.example/v1/a?x=1&y=2", "invalid_http_request"],
  ["https://api.example@evil.test/v1/a?x=1&y=2", "invalid_http_request"],
  ["ftp://api.example/v1/a?x=1&y=2", "invalid_http_request"],
  ["/v1/a?x=1&y=2", "invalid_http_request"],
  ["", "invalid_http_request"],
];

interface Signed {
  readonly proof: MandateOfflineProof;
  readonly pop: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly payload: Record<string, unknown>;
}

async function sign(holder: Key, leaf: Key, body: string | undefined, iat = NOW): Promise<Signed> {
  const request = rootRequest({ scopes: ["mandate:http:request?target=url:api.example"], cnf: { jwk: leaf.jwk } });
  const proof = await forgeRoot(holder, request);
  const signed = await signHttpRequest({ method: "POST", url: URL_SIGNED, ...(body === undefined ? {} : { body }) }, proof, leaf.privateKey, { iat, jti: "jti-1" });
  return { proof, pop: signed.pop, headers: signed.headers, payload: { ...signed.payload } };
}

export async function httpCases([holder, leaf, other]: ReadonlyArray<Key>): Promise<Array<SeededCase>> {
  const signed = await sign(holder!, leaf!, BODY);
  const bare = await sign(holder!, leaf!, undefined);
  const { "X-Mandate-Proof": proofHeader, "X-Mandate-Pop": popHeader } = signed.headers as Record<"X-Mandate-Proof" | "X-Mandate-Pop", string>;
  const base = { method: "POST", url: URL_SIGNED, headers: signed.headers, body: BODY };
  const item = (id: string, want: string, request: Record<string, unknown>, options: Record<string, unknown> = {}): SeededCase => ({
    id: `http/${id}`, kind: "http", input: { request: { ...base, ...request }, options: { ...OPTIONS, ...options } }, want,
  });
  const forged = async (id: string, want: string, over: Record<string, unknown>, header: unknown = { alg: "ES256", typ: "mandate-pop+jws" }, key = leaf!): Promise<SeededCase> =>
    item(id, want, { headers: { ...signed.headers, "X-Mandate-Pop": await forgeJws(key, header, { ...signed.payload, ...over }) } });
  const otherProof = await forgeRoot(holder!, { ...signed.proof.root.request, request_id: "other" });

  return [
    ...URLS.map(([url, want]) => item(`url ${JSON.stringify(url)}`, want, { url })),
    ...[["post", "ok"], [" POST ", "ok"], ["GET", "pop_request_mismatch"], ["PO ST", "invalid_http_request"], ["", "invalid_http_request"]].map(([method, want]) => item(`method ${JSON.stringify(method)}`, want!, { method })),
    item("other body", "pop_body_mismatch", { body: '{"amount":900}' }),
    item("body with trailing newline", "pop_body_mismatch", { body: `${BODY}\n` }),
    item("body dropped", "pop_body_mismatch", { body: null }),
    item("body added to a bodyless request", "pop_body_mismatch", { headers: bare.headers }),
    item("no body, none signed", "ok", { headers: bare.headers, body: null }),
    item("no body, hash required", "pop_body_mismatch", { headers: bare.headers, body: null }, { requireBodyHash: true }),
    item("expected origin", "ok", {}, { expectedRequestOrigin: "https://api.example" }),
    item("spoofed host", "pop_request_mismatch", {}, { expectedRequestOrigin: "https://real.example" }),
    item("no proof header", "missing_proof", { headers: { "X-Mandate-Pop": popHeader } }),
    item("no pop header", "missing_pop", { headers: { "X-Mandate-Proof": proofHeader } }),
    item("lower-case header names", "ok", { headers: { "x-mandate-proof": proofHeader, "x-mandate-pop": popHeader } }),
    item("pop sent twice and joined", "invalid_pop", { headers: { ...signed.headers, "X-Mandate-Pop": `${popHeader}, ${popHeader}` } }),
    item("proof sent twice and joined", "invalid_format", { headers: { ...signed.headers, "X-Mandate-Proof": `${proofHeader}, ${proofHeader}` } }),
    item("first of two pop values counts", "refused", { headers: { ...signed.headers, "X-Mandate-Pop": ["x.y.z", popHeader] } }),
    item("oversized pop", "invalid_pop", { headers: { ...signed.headers, "X-Mandate-Pop": "a".repeat(4097) } }),
    item("oversized proof", "invalid_format", { headers: { ...signed.headers, "X-Mandate-Proof": "a".repeat(32_769) } }),
    item("raw JSON proof", "ok", { headers: { ...signed.headers, "X-Mandate-Proof": canonicalJson(signed.proof) } }),
    item("proof swapped", "pop_chain_mismatch", {}, { proof: otherProof }),
    item("age 60", "ok", {}, { now: NOW + 60 }),
    item("age 61", "pop_expired", {}, { now: NOW + 61 }),
    item("30 seconds ahead", "ok", {}, { now: NOW - 30 }),
    item("31 seconds ahead", "pop_expired", {}, { now: NOW - 31 }),
    item("infinite window", "pop_expired", {}, { maxPopAgeSeconds: 0 }),
    await forged("signed by another key", "pop_invalid_signature", {}, undefined, other!),
    await forged("own key in header", "refused", {}, { alg: "ES256", typ: "mandate-pop+jws", jwk: other!.jwk }, other!),
    await forged("alg none", "invalid_pop", {}, { alg: "none", typ: "mandate-pop+jws" }),
    await forged("typ of a link", "invalid_pop", {}, { alg: "ES256", typ: "mandate-link+jws" }),
    await forged("unknown claim", "invalid_pop", { admin: true }),
    await forged("version 2", "invalid_pop", { v: 2 }),
    await forged("bearer in jti", "invalid_pop", { jti: "mnd_x" }),
    await forged("body hash removed", "pop_body_mismatch", { body_sha256: undefined }),
    await forged("body hash of nothing", "pop_body_mismatch", { body_sha256: await sha256Base64Url("") }),
  ];
}

/** Replace, insert, or delete one character of the URL. Accepted only when the parsed URL is unchanged. */
export async function urlCases(range: { readonly start: number; readonly count: number }, keys: ReadonlyArray<Key>): Promise<Array<SeededCase>> {
  const signed = await sign(keys[0]!, keys[1]!, BODY);
  const parts = (u: URL): string => JSON.stringify([u.origin, u.pathname, u.search.replace(/^\?/, "")]);
  const target = parts(new URL(URL_SIGNED));
  return Array.from({ length: range.count }, (_, i) => {
    const seed = range.start + i;
    const rng = createRng(seed);
    const at = rng.int("https://".length, URL_SIGNED.length);
    const char = rng.pick([..."/.?&=#%;:@\\ +az019\t\n", "%2e", "%2F", "/../", "//", "\u0000", "\u00e9", "\uff0f"]);
    const url = URL_SIGNED.slice(0, at) + char + URL_SIGNED.slice(at + (rng.chance(0.5) ? 1 : 0));
    let want = "invalid_http_request";
    if (URL.canParse(url)) {
      const u = new URL(url);
      if (u.username === "" && u.password === "") want = parts(u) === target ? "ok" : "pop_request_mismatch";
    }
    return { id: `url/${JSON.stringify(url)}`, seed, kind: "http" as const, input: { request: { method: "POST", url, headers: signed.headers, body: BODY }, options: OPTIONS }, want };
  });
}
