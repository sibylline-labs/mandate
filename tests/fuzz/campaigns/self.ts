/** `fuzz:self`: faults in the suite itself would hide faults in the packages, so check the parts that could. */

import { runLab } from "../../../packages/lab/dist/index.js";
import { attest, type Attestation } from "../lib/attestation.js";
import { parseOptions, shardRange, UsageError } from "../lib/options.js";
import { createRng } from "../lib/prng.js";
import { Recorder, type CampaignResult } from "../lib/report.js";
import { FAULTS, generateSchedule } from "../runtime/ledger-sim.mjs";
import { judge, shrink } from "./financial.js";

function firstFailure(inject: string): Attestation {
  const range = { start: 1, count: 500 };
  for (let seed = 1; seed <= range.count; seed += 1) {
    const schedule = generateSchedule(seed);
    const { invariant } = judge(schedule, inject);
    if (invariant !== null) return attest(range, seed, 0, { ...shrink(schedule, invariant, inject), inject });
  }
  return attest(range, range.count, 0);
}

export async function runSelf(): Promise<CampaignResult> {
  const rec = new Recorder("fuzz:self");

  for (const [seeds, shards] of [[1, 64], [63, 64], [64, 64], [65, 64], [12_000_000, 64], [1_000, 7]] as const) {
    let next = 5;
    for (let k = 0; k < shards; k += 1) {
      const r = shardRange(5, seeds, k, shards);
      rec.check(r.start === next && r.count >= 0, "shards-contiguous", null, () => `${seeds}/${shards}: shard ${k} starts at ${r.start}, want ${next}`);
      next = r.start + r.count;
    }
    rec.check(next === 5 + seeds, "shards-cover", null, () => `${seeds}/${shards} ended at ${next}`);
  }
  for (const bad of [["--seeds", "0"], ["--seeds", "1e3"], ["--shard", "1"], ["--shard", "4", "--shards", "4"], ["--nope"], ["--seeds", "1", "--iterations", "1"], ["--seed", "4294967295", "--seeds", "2"]]) {
    let refused = false;
    try {
      parseOptions(bad, 1);
    } catch (error) {
      refused = error instanceof UsageError;
    }
    rec.check(refused, "bad-usage-refused", null, () => bad.join(" "));
  }

  const [a, b, c] = [createRng(7), createRng(7), createRng(8)].map((rng) => Array.from({ length: 50 }, rng.next).join());
  rec.check(a === b && a !== c, "generator-repeats", null, () => "seed 7 twice, then seed 8");

  for (const fault of FAULTS) {
    const attestation = firstFailure(fault);
    const found = attestation.shrunkCounterexample;
    if (!rec.check(found !== undefined, "planted-fault-found", null, () => `${fault} survived 500 seeds`)) continue;
    rec.check(found!.minimalSteps.length <= 8, "shrinks", found!.seed, () => `${fault} kept ${found!.minimalSteps.length} steps`);

    // The packages' own reader of `dst-attestation@1` must accept the report.
    const report = await runLab({
      scenarios: ["concurrent-double-spend"],
      concurrencyDst: ({ seed, count, mode }) => ({ ...(mode === "vulnerable-ap2" ? attestation : attest({ start: seed, count }, count, 0)), seedsRun: mode === "vulnerable-ap2" ? 1 : count, seedRange: { start: seed, count } }),
    }).catch((error: unknown) => String(error));
    rec.check(typeof report === "object" && report.scenarios[0]?.concurrency?.vulnerable.counterexample.seed === found!.seed, "attestation-valid", found!.seed, () => JSON.stringify(report).slice(0, 300));

    // Run the printed command as a person would.
    const command = found!.reproCommand.replace(/^bun run dst:financial/, `${process.execPath} scripts/fuzz.ts financial`).split(" ");
    const proc = Bun.spawn(command, { stdout: "pipe", stderr: "ignore" });
    const [text, code] = await Promise.all([new Response(proc.stdout).text(), proc.exited]);
    rec.check(code === 1 && text.includes('"status":"fail"'), "repro-command-reproduces", found!.seed, () => `${found!.reproCommand} exited ${code}`);
  }
  return rec.result();
}
