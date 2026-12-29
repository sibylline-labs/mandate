/**
 * Injectable contract for the concurrency scenario. Any deterministic simulator
 * with this shape can replace the built-in seeded runner through
 * `runLab({ concurrencyDst })`. Reports are checked before the lab relies on them.
 */

import { LabError } from "../types.js";

export type ConcurrencyMode = "vulnerable-ap2" | "mandate-hold";

export interface ConcurrencyDstInput {
  readonly seed: number;
  readonly count: number;
  readonly mode: ConcurrencyMode;
  readonly capMinor?: number;
  readonly racers?: number;
}

export interface MinimalStep {
  readonly step: number;
  readonly actor: string;
  readonly op: string;
  readonly fault?: string;
}

export interface ShrunkCounterexample {
  readonly seed: number;
  readonly minimalSteps: ReadonlyArray<MinimalStep>;
  readonly invariantViolated: string;
  readonly reproCommand: string;
}

export interface ConcurrencyDstReport {
  readonly schema: "dst-attestation@1";
  readonly status: "pass" | "fail";
  readonly seedsRun: number;
  readonly seedRange: { readonly start: number; readonly count: number };
  readonly durationMs: number;
  readonly shrunkCounterexample?: ShrunkCounterexample;
}

export type MandateConcurrencyDst = (
  input: ConcurrencyDstInput,
) => ConcurrencyDstReport | Promise<ConcurrencyDstReport>;

/** The timing-free part of both runs, safe to put in a golden trace. */
export interface ConcurrencyEvidence {
  readonly seedRange: { readonly start: number; readonly count: number };
  readonly vulnerable: { readonly seedsRun: number; readonly counterexample: ShrunkCounterexample };
  readonly hold: { readonly seedsRun: number };
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;

function isCounterexample(v: unknown): v is ShrunkCounterexample {
  return (
    isRecord(v) &&
    isCount(v.seed) &&
    typeof v.invariantViolated === "string" &&
    typeof v.reproCommand === "string" &&
    Array.isArray(v.minimalSteps) &&
    v.minimalSteps.length > 0 &&
    v.minimalSteps.every(
      (s) =>
        isRecord(s) &&
        isCount(s.step) &&
        typeof s.actor === "string" &&
        typeof s.op === "string" &&
        (s.fault === undefined || typeof s.fault === "string"),
    )
  );
}

function checkReport(raw: unknown, input: ConcurrencyDstInput): ConcurrencyDstReport {
  const range = isRecord(raw) ? raw.seedRange : undefined;
  const valid =
    isRecord(raw) &&
    raw.schema === "dst-attestation@1" &&
    (raw.status === "pass" || raw.status === "fail") &&
    isCount(raw.seedsRun) &&
    raw.seedsRun >= 1 &&
    raw.seedsRun <= input.count &&
    isRecord(range) &&
    range.start === input.seed &&
    range.count === input.count &&
    (raw.shrunkCounterexample === undefined || isCounterexample(raw.shrunkCounterexample));
  if (!valid) {
    throw new LabError("lab_runner_invalid", `The ${input.mode} run did not return a valid dst-attestation@1 report`);
  }
  return raw as unknown as ConcurrencyDstReport;
}

/** Run both modes over one seed range. Refuses unless the baseline fails and the hold passes every seed. */
export async function collectConcurrencyEvidence(
  runner: MandateConcurrencyDst,
  options: { readonly seed: number; readonly count: number; readonly capMinor: number; readonly racers: number },
): Promise<ConcurrencyEvidence> {
  const vulnerableInput = { ...options, mode: "vulnerable-ap2" } as const;
  const holdInput = { ...options, mode: "mandate-hold" } as const;
  const vulnerable = checkReport(await runner(vulnerableInput), vulnerableInput);
  const hold = checkReport(await runner(holdInput), holdInput);

  const counterexample = vulnerable.shrunkCounterexample;
  if (vulnerable.status !== "fail" || counterexample === undefined) {
    throw new LabError("lab_scenario_failed", "No seed in the range made the check-then-record baseline overspend");
  }
  if (hold.status !== "pass" || hold.seedsRun !== options.count) {
    throw new LabError("lab_scenario_failed", "The Mandate hold did not pass every seed in the range");
  }
  return {
    seedRange: { start: options.seed, count: options.count },
    vulnerable: { seedsRun: vulnerable.seedsRun, counterexample },
    hold: { seedsRun: hold.seedsRun },
  };
}
