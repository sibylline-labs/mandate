export interface VectorFailure {
  readonly suite: string;
  readonly id: string;
  readonly ok: boolean;
  readonly detail: string;
}

export interface VectorSummary {
  readonly total: number;
  readonly passed: number;
  /** Cases run from `strict-wire-v1.json`; their failures are in `failures`, their count is not in `total`. */
  readonly strictWire: number;
  readonly failures: ReadonlyArray<VectorFailure>;
  readonly results: ReadonlyArray<VectorFailure>;
}

export function runGoldenVectors(
  mandate: unknown,
  suites: {
    readonly offline: unknown;
    readonly narrows: unknown;
    readonly stamp: unknown;
    readonly legacy: unknown;
    readonly httpPop?: unknown;
  },
): Promise<VectorSummary>;
