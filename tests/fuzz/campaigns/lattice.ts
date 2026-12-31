/** `fuzz:lattice`: scope containment, scope grammar, displayed text, canonical JSON, and ref boundaries. */

import { isDeepStrictEqual } from "node:util";
import {
  canonicalJson,
  canonicalScope,
  coveringScope,
  describeMandateScope,
  narrows,
  narrowsAll,
  parseRef,
  parseScope,
  printScope,
  refContains,
  type MandateRefOracle,
} from "../../../packages/core/dist/index.js";
import type { CampaignOptions } from "../lib/options.js";
import { createRng, type Rng } from "../lib/prng.js";
import { Recorder, type CampaignResult } from "../lib/report.js";
import { FUZZ_REGISTRY, literal, modelCovers, narrowScope, randomScope, type ModelScope } from "../lib/scope-model.js";

const ctx = { registry: FUZZ_REGISTRY };
const VERBS = Object.keys(FUZZ_REGISTRY);
/** Verbs whose sentence a person reads. The `fuzz:` ones have templates of our own making. */
const SHIPPED = VERBS.filter((v) => !v.startsWith("fuzz:"));
const DENSE = ["fuzz:all", "fuzz:all", "fuzz:either", "tool:call", "http:request", "payments:spend", "role:tpm", "gate:skip", "work:admin"];

function containment(rec: Recorder, rng: Rng, seed: number): void {
  const pool = rng.chance(0.7) ? [rng.pick(DENSE)] : DENSE;
  const root = randomScope(rng, pool);
  const scopes: ReadonlyArray<ModelScope> = [root, narrowScope(rng, root), randomScope(rng, pool), randomScope(rng, pool), randomScope(rng, VERBS)];
  const lits = scopes.map(literal);
  const covers = scopes.map((p) => scopes.map((c) => modelCovers(p, c)));
  scopes.forEach((_, i) => {
    rec.check(narrows([lits[i]], lits[i], ctx), "reflexive", seed, () => lits[i]!);
    scopes.forEach((_c, j) => {
      const got = narrows([lits[i]], lits[j], ctx);
      rec.check(got === covers[i]![j], "matches-model", seed, () => `${lits[i]} covers ${lits[j]}: got ${got}`);
      if (i !== j) rec.hit(got ? "covered" : "not-covered");
      if (got && narrows([lits[j]], lits[i], ctx)) {
        const bare = (s: string): string => s.replace(/^sr:us:/, "");
        rec.check(bare(lits[i]!) === bare(lits[j]!), "antisymmetric", seed, () => `${lits[i]} and ${lits[j]} cover each other`);
      }
    });
  });

  // A chain of delegations must never reach something its root does not grant.
  const chain = [root];
  for (let hop = rng.int(2, 8); hop > 0; hop -= 1) chain.push(narrowScope(rng, chain.at(-1)!));
  const line = chain.map(literal);
  for (let i = 1; i < line.length; i += 1) {
    rec.check(narrows([line[i - 1]], line[i], ctx), "narrowed-child-accepted", seed, () => `${line[i - 1]} -> ${line[i]}`);
    rec.check(narrows([line[0]], line[i], ctx), "transitive", seed, () => `${line[0]} does not cover hop ${i} ${line[i]}`);
  }

  // A bundle grants exactly what one of its members grants.
  const [child, ...bundle] = lits;
  const each = bundle.filter((p) => narrows([p], child, ctx)).sort();
  const best = coveringScope(bundle, child, ctx);
  rec.check(best === (each[0] ?? null), "no-merging", seed, () => `${JSON.stringify(bundle)} on ${child}: got ${best}, want ${each[0] ?? null}`);
  rec.check(coveringScope(rng.shuffle(bundle), child, ctx) === best, "order-independent", seed, () => `${JSON.stringify(bundle)} on ${child}`);
  rec.check(narrowsAll(bundle, [child, bundle[0]], ctx) === (best !== null), "all-means-every", seed, () => `${JSON.stringify(bundle)} on ${child}`);
}

/** Two halves of a grant held in two scopes do not add up to the whole. */
function convexity(rec: Recorder, rng: Rng, seed: number): void {
  const [lo, hi] = [rng.int(1, 5), rng.int(6, 20)];
  const parts = [`mandate:fuzz:all?e=a&n=${hi}&s=a`, `mandate:fuzz:all?e=a&n=${lo}&s=a,b`];
  const wants = [`mandate:fuzz:all?e=a&n=${hi}&s=a,b`, `mandate:fuzz:all?e=a&n=${lo + 1}&s=b`];
  for (const want of wants) rec.check(!narrows(parts, want, ctx), "not-convex", seed, () => `${JSON.stringify(parts)} covered ${want}`);
}

const HOSTILE = ["\u202e", "\u2066", "\u200b", "\u0000", "\u001b", "\n", "\r", "\t", " ", "\ufeff", "\uff0f", "\u0430", "e\u0301", "\ud800", "%2f", "*", "+", "\u2028", "#", ";", "\\", "'", '"', "{", "}"];

function grammar(rec: Recorder, rng: Rng, seed: number, seen: Map<string, string>): void {
  const text = literal(randomScope(rng, SHIPPED));
  const parsed = parseScope(text);
  if (!rec.check(parsed !== null, "parses", seed, () => text)) return;
  rec.check(printScope(parsed!) === text && canonicalScope(text) === text, "print-parse-identity", seed, () => text);

  const [head, query] = text.split("?") as [string, string | undefined];
  if (query !== undefined) {
    const shuffled = `${head}?${rng.shuffle(query.split("&")).join("&")}`;
    rec.check(canonicalScope(shuffled) === text, "canonical-order", seed, () => shuffled);
    rec.check(shuffled === text || describeMandateScope(shuffled, ctx) === null, "non-canonical-not-shown", seed, () => shuffled);
    const twice = `${text}&${query.split("&")[0]}`;
    rec.check(parseScope(twice) === null, "duplicate-key-refused", seed, () => twice);
  }

  // The sentence a person approves must identify the scope. The legacy prefix names the same grant.
  const sentence = describeMandateScope(text, ctx);
  if (rec.check(sentence !== null && /^[\x20-\x7e]+$/.test(sentence), "plain-sentence", seed, () => `${text}: ${JSON.stringify(sentence)}`)) {
    const bare = text.replace(/^sr:us:/, "");
    const other = seen.get(sentence!);
    rec.check(other === undefined || other === bare, "distinct-sentence", seed, () => `${bare} and ${other} both read ${JSON.stringify(sentence)}`);
    if (seen.size < 200_000) seen.set(sentence!, bare);
  }

  const at = rng.int(0, text.length);
  const bad = text.slice(0, at) + rng.pick(HOSTILE) + text.slice(at);
  rec.check(parseScope(bad) === null && describeMandateScope(bad, ctx) === null, "hostile-character-refused", seed, () => JSON.stringify(bad));
}

type Json = null | boolean | number | string | ReadonlyArray<Json> | { readonly [k: string]: Json };
const KEYS = ["a", "b", "aa", "", "__proto__", "constructor", "10", "9", "\u20ac", "\ud83d\ude00", "\ufb33", '"', "a\u0000"];

function randomJson(rng: Rng, depth: number): Json {
  const roll = rng.int(0, depth > 0 ? 7 : 4);
  if (roll === 0) return rng.pick([null, true, false]);
  if (roll === 1) return rng.pick([0, 1, -1, 1e21, 1e-7, 0.1, 2 ** 53, rng.int(-1e6, 1e6)]);
  if (roll <= 4) return rng.pick([...KEYS, "null", "1", "[]", "\\", "\ud800", "\u2028", "a,b", '","']);
  if (roll === 5) return Array.from({ length: rng.int(0, 3) }, () => randomJson(rng, depth - 1));
  return Object.fromEntries(rng.shuffle(KEYS).slice(0, rng.int(0, 4)).map((k) => [k, randomJson(rng, depth - 1)]));
}

/** Structural equality, written without serializing. */
function equal(a: Json, b: Json): boolean {
  if (typeof a !== "object" || typeof b !== "object" || a === null || b === null) return a === b;
  if (Array.isArray(a) || Array.isArray(b)) return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((v, i) => equal(v as Json, b[i] as Json));
  const [x, y] = [a, b] as [Record<string, Json>, Record<string, Json>];
  const keys = Object.keys(x);
  return keys.length === Object.keys(y).length && keys.every((k) => Object.hasOwn(y, k) && equal(x[k]!, y[k]!));
}

const reorder = (rng: Rng, v: Json): Json =>
  typeof v !== "object" || v === null
    ? v
    : Array.isArray(v)
      ? v.map((x) => reorder(rng, x as Json))
      : Object.fromEntries(rng.shuffle(Object.entries(v)).map(([k, x]) => [k, reorder(rng, x as Json)]));

function canonical(rec: Recorder, rng: Rng, seed: number): void {
  const [a, b] = [randomJson(rng, 3), randomJson(rng, 1)];
  const text = canonicalJson(a);
  rec.check(equal(JSON.parse(text) as Json, a), "canonical-json-lossless", seed, () => text);
  rec.check(canonicalJson(reorder(rng, a)) === text, "canonical-json-order-free", seed, () => text);
  const other = randomJson(rng, 1);
  rec.check((canonicalJson(b) === canonicalJson(other)) === equal(b, other), "canonical-json-injective", seed, () => `${canonicalJson(b)} vs ${canonicalJson(other)}`);
  if (equal(b, other)) rec.hit("equal-json");
}

const REFS = [
  "linear:initiative/a", "linear:project/a", "linear:ABC-1", "github:a", "github:a/b", "github:a/b/pull/1", "github:a/bc", "url:a.test", "url:a.test/a", "url:a.test/ab",
  "url:a.test:80", "url:aa.test", "path:a", "path:a/b", "path:ab", "card:1", "card:1/a", "card:1/ab", "drive:a",
];
const BAD_REFS = [
  "path:a/../b", "path:./a", "path:/a", "path:a/", "path:a//b", "path:", "url:a.test/", "url:A.test", "url:a.test/..", "url:user@a.test", "url:-a.test", "url:a..test",
  "github:", "github:a/b/c", "github:a/b/pull/0", "github:a/b/pull/1/2", "github:-a", "linear:abc-1", "linear:ABC-0", "card:a/../b", "card:", ":a", "Path:a", "path:a%2fb", "path:a\\b", "", "path",
];

const NOT_TEXT: ReadonlyArray<unknown> = [undefined, null, 5, {}, ["path:a"]];

/** What `parseRef` owes for a valid literal, derived from the literal alone. */
function refShape(literal: string): unknown {
  const [provider, id] = [literal.slice(0, literal.indexOf(":")), literal.slice(literal.indexOf(":") + 1)];
  const parts = id.split("/");
  if (provider === "linear") return { literal, provider, kind: parts.length === 1 ? "item" : parts[0], id: parts.at(-1) };
  if (provider === "github") return { literal, provider, kind: ["owner", "repo", "", "resource"][parts.length - 1], id, segments: parts };
  if (provider === "url" || provider === "path") return { literal, provider, kind: "prefix", id, segments: parts };
  return { literal, provider, kind: "custom", id };
}

function refs(rec: Recorder, rng: Rng, seed: number): void {
  const p = rng.pick([...REFS, ...REFS, ...BAD_REFS]);
  // Two refs picked apart are seldom related, so a third of the pairs share a prefix.
  const c = rng.pick(rng.chance(0.3) ? [p, ...REFS.filter((r) => r.startsWith(p))] : [...REFS, ...BAD_REFS]);
  const calls: Array<string> = [];
  const oracles: ReadonlyArray<readonly [string, MandateRefOracle]> = [
    ["yes", (a, b) => (calls.push(`${a.provider}>${b.provider}`), true)],
    ["truthy", (() => "yes") as unknown as MandateRefOracle],
    ["promise", (() => Promise.resolve(true)) as unknown as MandateRefOracle],
  ];
  const own = refContains(p, c);
  const providerOf = (r: string): string => r.slice(0, r.indexOf(":"));
  const structural = REFS.includes(p) && REFS.includes(c) && (p === c || (/^(path|url|github):/.test(p) && c.startsWith(`${p}/`)));
  rec.check(own === structural, "ref-boundary", seed, () => `${p} contains ${c}: got ${own}`);
  for (const [name, oracle] of oracles) {
    const got = refContains(p, c, oracle);
    const may = REFS.includes(p) && REFS.includes(c) && providerOf(p) === providerOf(c);
    rec.check(!got || own || (name === "yes" && may), "oracle-contained", seed, () => `${name} oracle made ${p} contain ${c}`);
  }
  // A Linear item or project can never contain something of a higher rank, whatever the oracle says.
  if (p === "linear:ABC-1" && c !== p) rec.check(!refContains(p, c, () => true) || c.startsWith("linear:ABC"), "oracle-rank", seed, () => `${p} contains ${c}`);
  rec.check(calls.every((x) => x.split(">")[0] === x.split(">")[1]), "oracle-same-provider", seed, () => calls.join());
  if (!REFS.includes(c)) rec.check(parseRef(c) === null, "bad-ref-refused", seed, () => c);
  else rec.check(isDeepStrictEqual(parseRef(c), refShape(c)), "ref-shape", seed, () => JSON.stringify(parseRef(c)));
  const junk = rng.pick(NOT_TEXT);
  rec.check(parseRef(junk) === null && !refContains(junk, c) && !refContains(p, junk) && !refContains(junk, junk, () => true), "non-text-ref-refused", seed, () => String(junk));
}

export async function runLattice({ range }: CampaignOptions): Promise<CampaignResult> {
  const rec = new Recorder("fuzz:lattice");
  const seen = new Map<string, string>();
  for (let i = 0; i < range.count; i += 1) {
    const seed = range.start + i;
    const rng = createRng(seed);
    containment(rec, rng, seed);
    convexity(rec, rng, seed);
    for (let k = 0; k < 4; k += 1) grammar(rec, rng, seed, seen);
    canonical(rec, rng, seed);
    refs(rec, rng, seed);
  }
  if (range.count >= 1_000) rec.require(["covered", "not-covered", "equal-json"]);
  return rec.result();
}
