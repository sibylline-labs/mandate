/**
 * Closed error codes and result contracts for `@sibylline-labs/mandate-lab`.
 * Every code in `LAB_ERROR_CODES` has a matching `### <code>` heading in `docs/ERRORS.md`.
 */

import type { ConcurrencyEvidence } from "./concurrency/contract.js";

export const LAB_ERROR_CODES = ["lab_runner_invalid", "lab_scenario_failed"] as const;
export type LabErrorCode = (typeof LAB_ERROR_CODES)[number];

export class LabError extends Error {
  override readonly name = "LabError";
  constructor(
    readonly code: LabErrorCode,
    detail: string,
  ) {
    super(detail);
  }
}

export const SCENARIO_IDS = [
  "multi-hop-delegation",
  "unknown-constraint",
  "mid-checkout-revocation",
  "unguarded-signing",
  "concurrent-double-spend",
] as const;
export type ScenarioId = (typeof SCENARIO_IDS)[number];

/** At least one entry, so a scenario without a citation or a concession does not compile. */
export type NonEmpty<T> = readonly [T, ...ReadonlyArray<T>];

export interface Citation {
  readonly source: string;
  readonly section: string;
  /** Verbatim text from the pinned source, with line breaks collapsed to spaces. */
  readonly quote: string;
  readonly url: string;
}

export interface LabStep {
  readonly actor: string;
  readonly action: string;
  readonly outcome: "ok" | "refused" | "exploited";
  readonly detail: string;
}

export interface UpstreamOutcome {
  readonly exploited: boolean;
  /** Pence authorised outside the user's intent. */
  readonly exposedMinor: number;
  /** How far that amount got in the model. */
  readonly reach: string;
  readonly steps: ReadonlyArray<LabStep>;
}

export interface MandateOutcome {
  readonly blocked: boolean;
  readonly exposedMinor: number;
  /** Refusal codes returned by the Mandate library, in order. */
  readonly codes: ReadonlyArray<string>;
  readonly steps: ReadonlyArray<LabStep>;
}

export interface ScenarioResult {
  readonly id: ScenarioId;
  readonly title: string;
  readonly target: string;
  readonly finding: string;
  readonly citations: NonEmpty<Citation>;
  readonly concessions: NonEmpty<string>;
  readonly upstream: UpstreamOutcome;
  readonly mandate: MandateOutcome;
  readonly concurrency?: ConcurrencyEvidence;
}

export interface LabReport {
  readonly schema: "mandate-lab-trace@1";
  readonly currency: "GBP";
  readonly scenarios: ReadonlyArray<ScenarioResult>;
  readonly summary: {
    readonly total: number;
    readonly reproduced: number;
    readonly blocked: number;
    readonly mandateExposedMinor: number;
  };
  readonly limits: ReadonlyArray<string>;
}
