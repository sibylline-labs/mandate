/** Built-in seeded concurrency runner. Synchronous, pure ES2022, no I/O. */

import type { ConcurrencyDstInput, ConcurrencyDstReport } from "./contract.js";
import { execute, generateSchedule, shrink } from "./schedule.js";

export const DEFAULT_CAP_MINOR = 50_000;
export const DEFAULT_RACERS = 3;
export const MAX_SEED = 0xffff_ffff;
export const MAX_SEED_COUNT = 10_000;
export const MAX_RACERS = 16;

const inRange = (v: number, min: number, max: number) => Number.isSafeInteger(v) && v >= min && v <= max;

/** Explore `count` seeds from `seed`, stopping at the first violation and shrinking it. */
export function runMandateConcurrencyDst(input: ConcurrencyDstInput): ConcurrencyDstReport {
  const { seed, count, mode, capMinor = DEFAULT_CAP_MINOR, racers = DEFAULT_RACERS } = input;
  if (!inRange(count, 1, MAX_SEED_COUNT) || !inRange(seed, 0, MAX_SEED - count + 1)) {
    throw new RangeError(`runMandateConcurrencyDst: seed must be 0..${MAX_SEED} and count 1..${MAX_SEED_COUNT}`);
  }
  if (!inRange(capMinor, 1, Number.MAX_SAFE_INTEGER / MAX_RACERS) || !inRange(racers, 2, MAX_RACERS)) {
    throw new RangeError(`runMandateConcurrencyDst: capMinor must be positive and racers 2..${MAX_RACERS}`);
  }

  const started = performance.now();
  const base = { schema: "dst-attestation@1", seedRange: { start: seed, count } } as const;
  for (let i = 0; i < count; i++) {
    const current = seed + i;
    const schedule = generateSchedule(current, capMinor, racers);
    const { violated } = execute(schedule, mode);
    if (violated === null) continue;
    return {
      ...base,
      status: "fail",
      seedsRun: i + 1,
      durationMs: performance.now() - started,
      shrunkCounterexample: {
        seed: current,
        minimalSteps: shrink(schedule, mode, violated).steps,
        invariantViolated: violated,
        reproCommand: `bunx @sibylline-labs/mandate-lab --scenario concurrent-double-spend --seed ${current}`,
      },
    };
  }
  return { ...base, status: "pass", seedsRun: count, durationMs: performance.now() - started };
}
