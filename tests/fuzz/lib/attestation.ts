/** `dst-attestation@1`: what a simulation ran, and the smallest schedule that broke it. */

import type { ConcurrencyDstReport, MinimalStep } from "../../../packages/lab/dist/index.js";
import type { Op, Schedule } from "../runtime/ledger-sim.mjs";
import type { SeedRange } from "./options.js";

export type Attestation = ConcurrencyDstReport;

const describe = (o: Op, { tree, purchases }: Schedule): string => {
  const p = o.p === undefined ? undefined : purchases[o.p];
  const target = p === undefined ? "" : ` ${p.key} on ${tree[p.node]!.id}`;
  const amount = o.op === "reserve" ? ` amount ${o.amount ?? p!.amount} ttl ${p!.ttl}` : o.amount === undefined ? "" : ` amount ${o.amount}`;
  const rest = [o.node === undefined ? "" : ` ${tree[o.node]!.id}`, o.delta === undefined ? "" : ` ${o.delta}s`, o.count === undefined ? "" : ` x${o.count}`];
  return `${o.op}${target}${amount}${rest.join("")}`;
};

export const minimalSteps = (schedule: Schedule): ReadonlyArray<MinimalStep> =>
  schedule.ops.map((o, i) => ({ step: i + 1, actor: o.actor, op: describe(o, schedule), ...(o.fault === undefined ? {} : { fault: o.fault }) }));

export function attest(
  range: SeedRange,
  seedsRun: number,
  durationMs: number,
  counterexample?: { readonly schedule: Schedule; readonly invariant: string; readonly inject: string | null },
): Attestation {
  const base = { schema: "dst-attestation@1", seedsRun, seedRange: { start: range.start, count: range.count }, durationMs } as const;
  if (counterexample === undefined) return { ...base, status: "pass" };
  const { schedule, invariant, inject } = counterexample;
  return {
    ...base,
    status: "fail",
    shrunkCounterexample: {
      seed: schedule.seed,
      minimalSteps: minimalSteps(schedule),
      invariantViolated: invariant,
      reproCommand: `bun run dst:financial --seed ${schedule.seed} --seeds 1${inject === null ? "" : ` --inject ${inject}`}`,
    },
  };
}
