/**
 * Everything the suite can check inside one Bun process, stopping at the first failure.
 * `fuzz:mutation` runs this against a copy of the packages with one guard switched off.
 *
 * Exits 1 when a check failed and 0 when all passed. `--first <stage>` only changes the order.
 */

import { readFileSync } from "node:fs";
import * as mandate from "../../../packages/core/dist/index.js";
import * as payments from "../../../packages/payments/dist/index.js";
import { runCardVectors } from "../../runtimes/card-vector-runner.mjs";
import { runGoldenVectors } from "../../runtimes/vector-runner.mjs";
import { judge } from "../campaigns/financial.js";
import { runLattice } from "../campaigns/lattice.js";
import { runRedaction } from "../campaigns/redaction.js";
import { replayStore } from "../campaigns/wire-pop.js";
import { chainCase, confusionCases, rootCases } from "../lib/chain-corpus.js";
import { clientDataCases, flagCases, jwkCases, randomCase, scalarCases, type SeededCase } from "../lib/crypto-corpus.js";
import * as adapters from "../lib/doors-adapters.js";
import * as bounds from "../lib/doors-bounds.js";
import * as core from "../lib/doors-core.js";
import * as limits from "../lib/doors-limits.js";
import * as online from "../lib/doors-online.js";
import { newKeys } from "../lib/forge.js";
import { httpCases } from "../lib/http-corpus.js";
import { parseOptions } from "../lib/options.js";
import { Oracle } from "../lib/oracle.js";
import { Recorder, type CampaignResult } from "../lib/report.js";
import { meets } from "../lib/runtimes.js";
import { authoritySchedule, cardSchedule, gateSchedule } from "../lib/stack-sim.js";
import { generateSchedule } from "./ledger-sim.mjs";
import { evaluate } from "./verdicts.mjs";

class Failed extends Error {}

class StrictRecorder extends Recorder {
  override check(ok: boolean, check: string, seed: number | null, detail: () => string): boolean {
    if (!ok) throw new Failed(`${check}: ${detail().slice(0, 300)}`);
    return super.check(ok, check, seed, detail);
  }
}

const rec = new StrictRecorder("oracle");
const oracle = new Oracle(rec);
const json = (path: string): unknown => JSON.parse(readFileSync(path, "utf8"));

async function verdicts(cases: ReadonlyArray<SeededCase>): Promise<void> {
  for (const item of cases) {
    const got = await evaluate(mandate, payments, JSON.parse(JSON.stringify(item)) as SeededCase);
    if (!got.startsWith("ok") && !got.startsWith("threw:")) oracle.codes.add(got);
    if (item.want !== undefined) rec.check(meets(got, item.want), item.id, item.seed ?? null, () => `got ${got}, want ${item.want}`);
  }
}

function whole(result: CampaignResult): void {
  const first = result.failures[0];
  rec.check(first === undefined, result.campaign, null, () => `${first!.check} ${first!.detail}`);
}

const STAGES: Readonly<Record<string, () => Promise<void>>> = {
  doors: async () => {
    for (const run of [core, bounds, limits, online, adapters].flatMap((doors): ReadonlyArray<unknown> => Object.values(doors))) if (typeof run === "function" && run.name.endsWith("Doors")) await (run as (o: Oracle) => Promise<void>)(oracle);
  },
  crypto: async () => {
    const keys = await newKeys(4);
    const key = keys[0]!;
    await verdicts([...(await scalarCases(key)), ...jwkCases(key), ...(await flagCases(key)), ...(await clientDataCases(key))]);
    for (let seed = 1; seed <= 400; seed += 1) await verdicts([await randomCase(seed, keys)]);
  },
  wire: async () => {
    const keys = await newKeys(6);
    await verdicts([...(await rootCases(keys)), ...(await confusionCases(keys[0]!)), ...(await httpCases(keys))]);
    for (let seed = 1; seed <= 40; seed += 1) {
      await verdicts(await chainCase(seed, keys));
      replayStore(rec, seed);
    }
  },
  lattice: async () => whole(await runLattice(parseOptions(["--seeds", "120"], 1))),
  money: async () => {
    for (let seed = 1; seed <= 60; seed += 1) {
      const { invariant } = judge(generateSchedule(seed), null);
      rec.check(invariant === null, "ledger", seed, () => invariant!);
    }
    const keys = await newKeys(4);
    for (let seed = 1; seed <= 6; seed += 1) {
      await authoritySchedule(rec, seed, keys);
      await cardSchedule(rec, seed, keys);
      await gateSchedule(rec, seed, keys);
    }
  },
  redaction: async () => whole(await runRedaction(parseOptions(["--seeds", "25"], 1))),
  vectors: async () => {
    const golden = await runGoldenVectors(mandate, { offline: json("vectors/offline-v1.json"), narrows: json("vectors/narrows-v1.json"), stamp: json("vectors/stamp-v1.json"), legacy: json("vectors/legacy-attestation-v1.json"), httpPop: json("vectors/http-pop.json") });
    rec.same(golden.failures, [], "golden vectors", null);
    rec.same((await runCardVectors(payments, json("vectors/card-jit-v1.json"))).failures, [], "card vectors", null);
  },
};

const flag = (name: string): string | undefined => process.argv[process.argv.indexOf(name) + 1 || Infinity];
const only = flag("--only");
const first = flag("--first");
const order = only !== undefined ? [only] : [...(first === undefined ? [] : [first]), ...Object.keys(STAGES).filter((s) => s !== first)];
try {
  for (const stage of order) await STAGES[stage]!();
  if (process.argv.includes("--codes")) console.log(JSON.stringify([...oracle.codes].sort()));
} catch (error) {
  console.log(error instanceof Failed ? error.message : `threw ${error instanceof Error ? `${error.name}: ${error.message}` : String(error)}`.slice(0, 300));
  process.exit(1);
}
process.exit(0);
