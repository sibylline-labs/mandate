/** `dst:financial`: the spend ledger and the payment layers above it, simulated from seeds. */

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as mandate from "../../../packages/core/dist/index.js";
import { sqliteStorage } from "../../support/sqlite-storage.js";
import { attest } from "../lib/attestation.js";
import { newKeys } from "../lib/forge.js";
import { UsageError, type CampaignOptions } from "../lib/options.js";
import { Recorder, type CampaignResult } from "../lib/report.js";
import { authoritySchedule, cardSchedule, gateSchedule } from "../lib/stack-sim.js";
import { startWorkerd } from "../lib/workerd.js";
import { FAULTS, faultyStore, generateSchedule, runSchedule, shrinkSchedule, type Schedule } from "../runtime/ledger-sim.mjs";

/** The layers above the ledger verify signatures, so they run on a sample. */
const STACK_EVERY = 25;
/** Durable Object seeds per run: every seed of a small run, and this share of a large one. */
const OBJECT_FULL = 200;
const OBJECT_EVERY = 100;
const OBJECT_BATCH = 20;

/** Hazards a run of 1000 seeds must meet at least once. */
const HAZARDS = [
  "reserve:held:new", "reserve:held:replayed", "reserve:cap_exceeded", "reserve:revoked", "reserve:expired", "reserve:idempotency_conflict", "reserve:hold_expired",
  "capture:captured:new", "capture:captured:replayed", "capture:hold_expired", "capture:revoked", "capture:capture_exceeds_hold", "capture:hold_not_active", "capture:unknown_hold",
  "release:released:new", "release:released:replayed", "micro-hold-flood", "clock-backward", "clock-forward", "mid-flight-revocation", "mutated-retry", "depth-0", "depth-8", "over-32-racers",
  "authority-race", "authority-revoke", "card:approved", "card:cap_exceeded", "card:hold_conflict", "card:hold_unavailable", "card-capture", "card-release", "gate:ok", "gate:cap_exceeded", "gate:idempotency_conflict",
];

export type Verdict = { readonly invariant: string; readonly digest: string; readonly hazards: Readonly<Record<string, number>> } | { readonly invariant: null; readonly digest: string; readonly hazards: Readonly<Record<string, number>> };

/** Run a schedule over both stores. The invariant is `null` when both match the model and each other at every step. */
export function judge(schedule: Schedule, inject: string | null): Verdict {
  const sql = mandate.createSqlSpendStore(sqliteStorage());
  const a = runSchedule(mandate, schedule, mandate.createMemorySpendStore());
  const b = runSchedule(mandate, schedule, inject === null ? sql : faultyStore(sql, inject));
  const at = a.trace.findIndex((line, i) => line !== b.trace[i]);
  const invariant =
    a.violations[0] !== undefined ? `memory ${a.violations[0]}`
    : b.violations[0] !== undefined ? `sqlite ${b.violations[0]}`
    : a.digest !== b.digest ? `store-divergence: step ${at} memory "${a.trace[at]}" sqlite "${b.trace[at]}"`
    : null;
  return { invariant, digest: a.digest, hazards: a.hazards };
}

/** The part of an invariant that stays the same while a schedule shrinks. */
const kindOf = (invariant: string | null): string | null => (invariant === null ? null : invariant.slice(0, invariant.indexOf(":")));

export function shrink(schedule: Schedule, invariant: string, inject: string | null): { readonly schedule: Schedule; readonly invariant: string } {
  const kind = kindOf(invariant);
  const small = shrinkSchedule(schedule, (c) => kindOf(judge(c, inject).invariant) === kind);
  return { schedule: small, invariant: judge(small, inject).invariant! };
}

export async function runFinancial({ range, shard, out, inject }: CampaignOptions): Promise<CampaignResult> {
  if (inject !== null && !FAULTS.includes(inject)) throw new UsageError(`--inject must be one of ${FAULTS.join(", ")}`);
  const rec = new Recorder("dst:financial");
  const started = performance.now();
  const digests = new Map<number, string>();
  const wantsObject = (i: number): boolean => i < OBJECT_FULL || i % OBJECT_EVERY === 0;
  let seedsRun = 0;
  let found: { schedule: Schedule; invariant: string; inject: string | null } | undefined;

  for (let i = 0; i < range.count && found === undefined; i += 1) {
    const seed = range.start + i;
    const schedule = generateSchedule(seed);
    const verdict = judge(schedule, inject);
    seedsRun += 1;
    for (const [name, n] of Object.entries(verdict.hazards)) rec.hit(name, n);
    if (wantsObject(i)) digests.set(seed, verdict.digest);
    if (verdict.invariant !== null) found = { ...shrink(schedule, verdict.invariant, inject), inject };
    rec.check(verdict.invariant === null, "ledger", seed, () => verdict.invariant!);
  }

  const attestation = attest(range, seedsRun, performance.now() - started, found);
  if (out !== null) {
    mkdirSync(out, { recursive: true });
    writeFileSync(join(out, `dst-attestation-${shard}.json`), `${JSON.stringify(attestation, null, 2)}\n`);
  }
  if (attestation.shrunkCounterexample !== undefined) {
    rec.note(JSON.stringify(attestation));
    return rec.result();
  }
  // A planted fault that nothing noticed is a hole in the harness. The layers above are not under test here.
  if (inject !== null) return rec.result();

  const workerd = await startWorkerd(`financial-${shard}`);
  try {
    const seeds = [...digests.keys()];
    for (let at = 0; at < seeds.length; at += OBJECT_BATCH) {
      const batch = seeds.slice(at, at + OBJECT_BATCH);
      const runs = await workerd.post<Array<{ seed: number; digest: string; violations: Array<string> }>>("/ledger", { shard: (at / OBJECT_BATCH) % 8, seeds: batch });
      for (const { seed, digest, violations } of runs) {
        rec.check(violations.length === 0 && digest === digests.get(seed), "durable-object-parity", seed, () => violations[0] ?? `trace digest ${digest}, memory ${digests.get(seed)}`);
        rec.hit("durable-object-seed");
      }
    }
  } finally {
    await workerd.stop();
  }

  const keys = await newKeys(6);
  for (let i = 0; i < range.count; i += STACK_EVERY) {
    const seed = range.start + i;
    await authoritySchedule(rec, seed, keys);
    await cardSchedule(rec, seed, keys);
    await gateSchedule(rec, seed, keys);
  }
  if (range.count >= 1_000) rec.require(HAZARDS);
  return rec.result();
}
