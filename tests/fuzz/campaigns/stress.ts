/** `stress:dos`: memory under hostile load, latency at the largest legal input, and `mandate exec` arguments. */

import { join } from "node:path";
import { buildPaymentScope, verifyCardAuthorization, type SpendHoldRequest, type VerifiedCardAuthorization } from "../../../packages/payments/dist/index.js";
import { verifyOfflineProof, type MandateOfflineProof, type P256PublicJwk } from "../../../packages/core/dist/index.js";
import { fuzzExec } from "../lib/argv-fuzz.js";
import { chainCase, rootCases } from "../lib/chain-corpus.js";
import { forgeLink, forgeRoot, newKeys, NOW, ORIGIN, rootRequest, RP_ID, type Key } from "../lib/forge.js";
import { growth } from "../lib/heap.js";
import type { CampaignOptions } from "../lib/options.js";
import { createRng } from "../lib/prng.js";
import { Recorder, type CampaignResult } from "../lib/report.js";
import { startWorkerd, type WorkerdServer } from "../lib/workerd.js";

const NODE_SOAK = join(import.meta.dir, "../runtime/soak-node.mjs");
const OPTIONS = { expectedRpId: RP_ID, expectedOrigin: ORIGIN, allowUnenrolledRoot: true };
const VERIFY_P99_MS = 10;
const HOLD_P99_MS = 100;
const DEPTH = 8;
const SCOPES = 16;
const RACERS = 64;

/** Rises smaller than this are allocator noise, not growth. */
const NODE_SLACK_BYTES = 3e6;
/** One retained object per operation costs more than this. A clean run stays near a quarter of it. */
const NODE_BYTES_PER_OP = 200;
const WORKERD_SLACK_BYTES = 40e6;

/** The cap in every scope the benchmark signs. */
const CAP = 1e9;

interface Card {
  readonly proof: MandateOfflineProof;
  readonly enrolledPasskeys: ReadonlyArray<P256PublicJwk>;
}

/** `count` scopes without a merchant. Only the last one covers the purchase. */
const plainScopes = (count: number): ReadonlyArray<string> => [
  ...Array.from({ length: count - 1 }, (_, i) => buildPaymentScope({ maxCents: CAP, currency: "EUR", mcc: String(1000 + i) })),
  buildPaymentScope({ maxCents: CAP, currency: "USD" }),
];

/** A merchant ref at the 256-character limit, with as many path segments as fit. */
const longMerchant = (i: number): string => `url:shop${10 + i}.test/${"a/".repeat(119)}aa`;

/** Every link carries the whole of `scopes`. */
async function issue(keys: ReadonlyArray<Key>, depth: number, scopes: ReadonlyArray<string>, id: string): Promise<Card> {
  const request = rootRequest({ scopes, max_depth: depth, max_uses: 10_000, cnf: { jwk: keys[1]!.jwk }, request_id: id });
  let proof = await forgeRoot(keys[0]!, request);
  let parent: unknown = request;
  for (let i = 1; i <= depth; i += 1) {
    const link = await forgeLink(proof, parent, keys[1 + ((i - 1) % 4)]!, { iat: NOW, exp: NOW + 3000, max_depth: depth - i, max_uses: 10_000, scopes, cnf: { jwk: keys[1 + (i % 4)]!.jwk } });
    [proof, parent] = [link.proof, link.payload];
  }
  return { proof, enrolledPasskeys: [keys[0]!.jwk] };
}

const inputFor = (card: Card, authorizationId: string, merchant?: string) => ({ request: { authorizationId, amountCents: 1, currency: "USD" as const, mcc: "5411", ...(merchant !== undefined ? { merchant } : {}) }, ...card });

async function hostile(seed: number, keys: ReadonlyArray<Key>): Promise<ReadonlyArray<unknown>> {
  const rng = createRng(seed);
  const out: Array<unknown> = [...(await rootCases(keys)), ...(await Promise.all(Array.from({ length: 60 }, (_, i) => chainCase(seed + i, keys)))).flat()].filter((c) => c.want !== undefined && !c.want.startsWith("ok")).map((c) => c.input.proof);
  for (let i = 0; i < 40; i += 1) out.push(rng.pick<unknown>(["a".repeat(rng.int(1, 60_000)), { version: "mandate-proof@1", root: "x".repeat(rng.int(1, 5_000)), links: [] }, { version: "mandate-proof@1", root: {}, links: Array(200).fill("a.b.c") }, rng.int(0, 1e9)]));
  // Some cases are only wrong for the options they came with. Here every proof meets the same options.
  const refused = await Promise.all(out.map(async (proof) => !(await verifyOfflineProof(proof, { ...OPTIONS, now: NOW })).ok));
  return out.filter((_, i) => refused[i]);
}

async function nodeSoak(rec: Recorder, keys: ReadonlyArray<Key>, seed: number, scale: number, leak: boolean): Promise<void> {
  const cards = await Promise.all([1, 2, 3].map((d) => issue(keys, d, plainScopes(2), `soak-${d}`)));
  const samples = 24;
  const ops = 150 * scale;
  const garbage = await hostile(seed, keys);
  const body = JSON.stringify({ now: NOW, options: OPTIONS, garbage, valid: cards.map((c) => ({ input: inputFor(c, "x"), chain: "c" })) });
  const proc = Bun.spawn(["node", "--expose-gc", "--max-old-space-size=256", NODE_SOAK, String(samples), String(ops), ...(leak ? ["leak"] : [])], { stdin: new Blob([body]), stdout: "pipe", stderr: "pipe" });
  const [text, errors, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  if (!rec.check(code === 0, "node-soak-finished", seed, () => `exit ${code}: ${errors.slice(-400)}`)) return;
  const { heap, outcomes, uncaught } = JSON.parse(text) as { heap: Array<number>; outcomes: Record<string, number>; uncaught: Array<string> };
  const g = growth(heap, ops);
  rec.check(uncaught.length === 0, "node-no-uncaught", seed, () => uncaught.slice(0, 3).join("; "));
  rec.check((outcomes["GARBAGE ACCEPTED"] ?? 0) === 0, "node-garbage-refused", seed, () => JSON.stringify(outcomes));
  rec.check((outcomes.held ?? 0) > 0, "node-valid-held", seed, () => JSON.stringify(outcomes));
  rec.check(g.risen < NODE_SLACK_BYTES && g.perOp < NODE_BYTES_PER_OP, "node-heap-flat", seed, () => `heap rose ${(g.risen / 1e6).toFixed(1)}MB, ${g.perOp.toFixed(0)} bytes per operation, over ${samples * ops} operations`);
  rec.note(`node heap after collection: ${(heap[0]! / 1e6).toFixed(1)}MB first, ${(heap.at(-1)! / 1e6).toFixed(1)}MB last, ${g.perOp.toFixed(1)} bytes per operation, ${JSON.stringify(outcomes)}`);
}

function residentBytes(pid: number): number {
  const out = Bun.spawnSync(["ps", "-o", "rss=", "-p", String(pid)]).stdout.toString().trim();
  return Number(out) * 1024;
}

async function workerdSoak(rec: Recorder, workerd: WorkerdServer, keys: ReadonlyArray<Key>, seed: number, scale: number): Promise<void> {
  const card = await issue(keys, 2, plainScopes(2), "soak-worker");
  const garbage = (await hostile(seed, keys)).map((proof, i) => ({ id: `g${i}`, kind: "proof", input: { proof, options: { ...OPTIONS, now: NOW } }, want: "refused" }));
  const rss: Array<number> = [];
  const samples = 24;
  for (let s = 0; s < samples; s += 1) {
    const work: Array<Promise<void>> = [];
    for (let k = 0; k < 4 * scale; k += 1) {
      work.push(workerd.post<Array<string>>("/verdicts", garbage).then((got) => void rec.check(got.every((v) => !v.startsWith("ok") && !v.startsWith("threw")), "workerd-garbage-refused", seed, () => got.filter((v) => v.startsWith("ok") || v.startsWith("threw")).slice(0, 3).join())));
      for (let j = 0; j < Math.ceil(garbage.length / 90); j += 1) {
        const id = `s${s}-${k}-${j}`;
        work.push(workerd.post<{ code: string }>("/authorize", { input: inputFor(card, id), options: { ...OPTIONS, now: NOW } }).then(({ code }) => void rec.check(code === "approved", "workerd-valid-held", seed, () => code)));
      }
      // Bodies that are not JSON, from a client that does not care.
      work.push(fetch(`${workerd.url}/verdicts`, { method: "POST", body: "{".repeat(5_000) }).then((r) => void rec.check(r.status === 400, "workerd-bad-body", seed, () => `HTTP ${r.status}`)));
    }
    await Promise.all(work);
    rss.push(residentBytes(workerd.pid()));
  }
  const g = growth(rss, 4 * scale * garbage.length);
  rec.check(g.risen < WORKERD_SLACK_BYTES, "workerd-memory-flat", seed, () => `resident memory rose ${(g.risen / 1e6).toFixed(1)}MB`);
  rec.note(`workerd resident memory: ${(rss[0]! / 1e6).toFixed(0)}MB first, ${(rss.at(-1)! / 1e6).toFixed(0)}MB last, ${samples * 4 * scale * garbage.length} hostile proofs`);
}

const quantile = (xs: ReadonlyArray<number>, q: number): number => [...xs].sort((a, b) => a - b)[Math.ceil(xs.length * q) - 1]!;

async function timeVerify(card: Card, merchant?: string): Promise<{ readonly times: ReadonlyArray<number>; readonly verified: VerifiedCardAuthorization }> {
  const options = { ...OPTIONS, now: () => NOW };
  const times: Array<number> = [];
  let verified: VerifiedCardAuthorization | undefined;
  for (let i = 0; i < 350; i += 1) {
    const input = inputFor(card, `v${i}`, merchant);
    const started = performance.now();
    const res = await verifyCardAuthorization(input, options);
    const ms = performance.now() - started;
    if (!res.ok) throw new Error(`worst-case card refused: ${res.code}`);
    verified = res;
    if (i >= 50) times.push(ms);
  }
  return { times, verified: verified! };
}

async function latency(rec: Recorder, workerd: WorkerdServer, keys: ReadonlyArray<Key>, enforce: boolean): Promise<void> {
  const { times: verify, verified } = await timeVerify(await issue(keys, DEPTH, plainScopes(SCOPES), "worst"));
  const refScopes = Array.from({ length: SCOPES }, (_, i) => buildPaymentScope({ maxCents: CAP, currency: "USD", merchant: longMerchant(i) }));
  const { times: verifyRefs } = await timeVerify(await issue(keys, DEPTH, refScopes, "worst-refs"), longMerchant(SCOPES - 1));
  const { rootId, chainDigest, scope, hops } = verified;
  const now = Math.floor(Date.now() / 1000);
  const request = (holdId: string): SpendHoldRequest => ({ holdId, rootId, chainDigest, scope, amountCents: 1, currency: "USD", hops, now, expiresAt: now + 600 });
  const hold: Array<number> = [];
  for (let round = 0; round < 12; round += 1) {
    await Promise.all(
      Array.from({ length: RACERS }, async (_, i) => {
        const body = request(`h${round}-${i}`);
        const started = performance.now();
        const res = await workerd.post<{ ok: boolean }>("/reserve", body);
        const ms = performance.now() - started;
        rec.check(res.ok, "contended-hold", null, () => JSON.stringify(res));
        if (round >= 2) hold.push(ms);
      }),
    );
  }
  const show = (xs: ReadonlyArray<number>): string => `p50 ${quantile(xs, 0.5).toFixed(2)}ms p99 ${quantile(xs, 0.99).toFixed(2)}ms max ${quantile(xs, 1).toFixed(2)}ms (n=${xs.length})`;
  rec.note(`verify, depth ${DEPTH} with ${SCOPES}x${SCOPES} scopes: ${show(verify)}, budget p99 < ${VERIFY_P99_MS}ms`);
  rec.note(`verify, the same with a ${longMerchant(0).length}-character merchant in every scope: ${show(verifyRefs)}, budget p99 < ${VERIFY_P99_MS}ms`);
  rec.note(`Durable Object hold, ${RACERS} callers on one object, ${DEPTH + 1} hops: ${show(hold)}, budget p99 < ${HOLD_P99_MS}ms`);
  for (const [name, xs, budget] of [["verify-p99", verify, VERIFY_P99_MS], ["verify-long-refs-p99", verifyRefs, VERIFY_P99_MS], ["hold-p99", hold, HOLD_P99_MS]] as const) {
    const met = quantile(xs, 0.99) < budget;
    if (enforce) rec.check(met, name, null, () => `${show(xs)}, budget ${budget}ms`);
    else if (!met) rec.note(`OVER BUDGET, not enforced in this run: ${name} ${show(xs)}, budget ${budget}ms`);
  }
}

/** `--seeds` scales the work: one seed is a smoke run. */
export async function runStress({ range, inject, reportLatency }: CampaignOptions): Promise<CampaignResult> {
  const rec = new Recorder("stress:dos");
  const scale = Math.min(20, range.count);
  const keys = await newKeys(6);
  if (inject === "leak") {
    await nodeSoak(rec, keys, range.start, scale, true);
    return rec.result();
  }
  const workerd = await startWorkerd("stress");
  try {
    // One at a time: each part measures time or memory.
    await latency(rec, workerd, keys, !reportLatency);
    await workerdSoak(rec, workerd, keys, range.start, scale);
  } finally {
    await workerd.stop();
  }
  await nodeSoak(rec, keys, range.start, scale, false);
  await fuzzExec(rec, range.start, 40 * scale);
  return rec.result();
}
