/** Runs the scenarios and totals the result. */

import { canonicalJson, sha256Hex } from "@sibylline-labs/mandate";
import type { MandateConcurrencyDst } from "./concurrency/contract.js";
import { runMandateConcurrencyDst } from "./concurrency/runner.js";
import { concurrentDoubleSpend } from "./scenarios/concurrency.js";
import { unguardedSigning, unknownConstraint } from "./scenarios/constraints.js";
import { midCheckoutRevocation, multiHopDelegation } from "./scenarios/delegation.js";
import { SCENARIO_IDS, type LabReport, type ScenarioId, type ScenarioResult } from "./types.js";
import { createWorld, type World } from "./world.js";

export const DEFAULT_SEED = 1;
export const DEFAULT_SEED_COUNT = 1_000;

export const LAB_LIMITS: ReadonlyArray<string> = [
  "The upstream side runs small ports of the cited rules and sample code. It is not AP2 or Verifiable Intent production software.",
  "Layers are plain ES256 signatures instead of SD-JWT. Selective disclosure does not affect the rules shown.",
  "The passkey is a software key. It proves the protocol flow, not hardware custody.",
  "Amounts are what each model authorised outside the user's intent. No money moves.",
];

export interface LabOptions {
  readonly scenarios?: ReadonlyArray<ScenarioId>;
  readonly seed?: number;
  readonly seedCount?: number;
  /** Replaces the built-in concurrency runner with another deterministic simulator. */
  readonly concurrencyDst?: MandateConcurrencyDst;
}

export async function runLab(options: LabOptions = {}): Promise<LabReport> {
  const { seed = DEFAULT_SEED, seedCount: count = DEFAULT_SEED_COUNT, concurrencyDst = runMandateConcurrencyDst } = options;
  const run: Readonly<Record<ScenarioId, (world: World) => Promise<ScenarioResult>>> = {
    "multi-hop-delegation": multiHopDelegation,
    "unknown-constraint": unknownConstraint,
    "mid-checkout-revocation": midCheckoutRevocation,
    "unguarded-signing": unguardedSigning,
    "concurrent-double-spend": (world) => concurrentDoubleSpend(world, concurrencyDst, { seed, count }),
  };

  const world = await createWorld();
  const selected = SCENARIO_IDS.filter((id) => options.scenarios === undefined || options.scenarios.includes(id));
  const scenarios: Array<ScenarioResult> = [];
  for (const id of selected) scenarios.push(await run[id](world));

  return {
    schema: "mandate-lab-trace@1",
    currency: "GBP",
    scenarios,
    summary: {
      total: scenarios.length,
      reproduced: scenarios.filter((s) => s.upstream.exploited).length,
      blocked: scenarios.filter((s) => s.mandate.blocked && s.mandate.exposedMinor === 0).length,
      mandateExposedMinor: scenarios.reduce((sum, s) => sum + s.mandate.exposedMinor, 0),
    },
    limits: LAB_LIMITS,
  };
}

/** True when every selected attack reproduced and Mandate blocked every one. */
export const labPassed = ({ summary }: LabReport): boolean =>
  summary.total > 0 &&
  summary.reproduced === summary.total &&
  summary.blocked === summary.total &&
  summary.mandateExposedMinor === 0;

/** SHA-256 over the canonical JSON of a report. */
export const traceDigest = (report: LabReport): Promise<string> => sha256Hex(canonicalJson(report));
