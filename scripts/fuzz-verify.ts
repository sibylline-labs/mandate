/**
 * Check the attestations of a sharded run: `bun scripts/fuzz-verify.ts <dir> --seeds <n> [--seed <first>]`.
 *
 * A shard that was cancelled, skipped, or cut short leaves a hole in the seed range. This fails on any
 * hole, overlap, or failed attestation, so a green run means that every seed really ran.
 */

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import type { Attestation } from "../tests/fuzz/lib/attestation.js";
import { parseOptions, UsageError } from "../tests/fuzz/lib/options.js";

function find(dir: string): Array<string> {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? find(path) : /^dst-attestation-\d+\.json$/.test(name) ? [path] : [];
  });
}

export function problemsIn(attestations: ReadonlyArray<Attestation>, seed: number, seeds: number): ReadonlyArray<string> {
  const problems: Array<string> = [];
  let next = seed;
  for (const a of [...attestations].sort((x, y) => x.seedRange.start - y.seedRange.start)) {
    const { start, count } = a.seedRange;
    if (a.schema !== "dst-attestation@1") problems.push(`unknown schema ${JSON.stringify(a.schema)}`);
    if (a.status !== "pass") problems.push(`seed ${a.shrunkCounterexample?.seed}: ${a.shrunkCounterexample?.invariantViolated}\n  ${a.shrunkCounterexample?.reproCommand}`);
    else if (a.seedsRun !== count) problems.push(`seeds from ${start}: ran ${a.seedsRun} of ${count}`);
    if (start !== next) problems.push(start > next ? `seeds ${next}..${start - 1} never ran` : `seeds from ${start} ran twice`);
    next = Math.max(next, start + count);
  }
  if (next !== seed + seeds) problems.push(`seeds end at ${next - 1}, expected ${seed + seeds - 1}`);
  return problems;
}

function main([dir, ...rest]: ReadonlyArray<string>): number {
  if (dir === undefined || !existsSync(dir)) {
    console.error("usage: bun scripts/fuzz-verify.ts <dir> --seeds <n> [--seed <first>]");
    return 2;
  }
  try {
    const { seed, seeds } = parseOptions(rest, 1);
    const attestations = find(dir).map((path) => JSON.parse(readFileSync(path, "utf8")) as Attestation);
    const problems = problemsIn(attestations, seed, seeds);
    for (const p of problems) console.log(`FAIL  ${p}`);
    console.log(`${problems.length === 0 ? "PASS" : "FAIL"}  ${attestations.length} attestations over seeds ${seed}..${seed + seeds - 1}`);
    return problems.length === 0 ? 0 : 1;
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    console.error(error.message);
    return 2;
  }
}

if (import.meta.main) process.exit(main(process.argv.slice(2)));
