export type VerdictKind = "ecdsa" | "der" | "jwk" | "jws" | "webauthn" | "proof" | "http" | "stamp" | "attestation" | "receipt" | "card";

export interface VerdictCase {
  readonly id: string;
  readonly kind: VerdictKind;
  readonly input: Record<string, unknown>;
  /** Exact expected verdict, `"refused"` for any refusal, or absent when only runtime agreement is checked. */
  readonly want?: string;
}

/** `"ok"`, `"ok:<detail>"`, a refusal code, or `"threw:<name>"`. */
export function evaluate(mandate: unknown, payments: unknown, item: VerdictCase): Promise<string>;
export function evaluateAll(mandate: unknown, payments: unknown, cases: ReadonlyArray<VerdictCase>): Promise<Array<string>>;
