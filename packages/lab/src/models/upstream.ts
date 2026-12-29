/**
 * Small TypeScript ports of the upstream decision rules the lab exercises.
 * Layers are plain ES256 JWS rather than SD-JWT: selective disclosure does not
 * affect any rule modelled here.
 */

import {
  isP256PublicJwk,
  sha256Base64Url,
  signCompactEs256Jws,
  verifyCompactEs256Jws,
  type P256PublicJwk,
} from "@sibylline-labs/mandate";

export type Constraint = { readonly type: string } & Readonly<Record<string, unknown>>;

export interface ConstraintResult {
  readonly satisfied: boolean;
  readonly violations: ReadonlyArray<string>;
  readonly skipped: ReadonlyArray<string>;
}

/** Port of `check_constraints` in Verifiable Intent v0.1.0, limited to `payment.amount`. */
export function viCheckConstraints(
  constraints: ReadonlyArray<Constraint>,
  amountMinor: number,
  options: { readonly mode?: "permissive" | "strict"; readonly isOpenMandate?: boolean } = {},
): ConstraintResult {
  const { mode = "permissive", isOpenMandate = false } = options;
  const violations: Array<string> = [];
  const skipped: Array<string> = [];
  for (const constraint of constraints) {
    if (constraint.type === "payment.amount") {
      if (amountMinor > Number(constraint.max)) violations.push(`Amount exceeds maximum: ${amountMinor} > ${constraint.max}`);
    } else if (isOpenMandate || mode === "strict") {
      violations.push(`Unknown constraint type: ${constraint.type}`);
    } else {
      skipped.push(constraint.type);
    }
  }
  return { satisfied: violations.length === 0, violations, skipped };
}

export interface ViL2 {
  readonly exp: number;
  readonly cnf: { readonly jwk: P256PublicJwk };
  readonly constraints: ReadonlyArray<Constraint>;
}

export type ViVerdict = { readonly accepted: true; readonly amountMinor: number } | { readonly accepted: false; readonly reason: string };

export const signViL2 = (l2: ViL2, userKey: CryptoKey): Promise<string> =>
  signCompactEs256Jws(l2 as unknown as Record<string, unknown>, userKey, { typ: "kb-sd-jwt+kb" });

export async function signViL3(
  l2Jws: string,
  amountMinor: number,
  agentKey: CryptoKey,
  extra: Readonly<Record<string, unknown>> = {},
): Promise<string> {
  const payload = { sd_hash: await sha256Base64Url(l2Jws), amount: amountMinor, ...extra };
  return signCompactEs256Jws(payload, agentKey, { typ: "kb-sd-jwt" });
}

/** L3 verification rules of Verifiable Intent v0.1.0 section 5.7. No input carries revocation status. */
export async function verifyViChain(l2Jws: string, l3Jws: string, userJwk: P256PublicJwk, now: number): Promise<ViVerdict> {
  const l2 = await verifyCompactEs256Jws(l2Jws, userJwk, { expectedTyp: "kb-sd-jwt+kb" });
  if (!l2.ok) return { accepted: false, reason: "l2_signature_invalid" };
  const { exp, cnf, constraints } = l2.payload as unknown as ViL2;
  if (now >= exp) return { accepted: false, reason: "l2_expired" };
  if (!isP256PublicJwk(cnf.jwk)) return { accepted: false, reason: "l2_missing_cnf" };
  const l3 = await verifyCompactEs256Jws(l3Jws, cnf.jwk, { expectedTyp: "kb-sd-jwt" });
  if (!l3.ok) return { accepted: false, reason: "l3_not_signed_by_l2_cnf" };
  if ("cnf" in l3.payload) return { accepted: false, reason: "l3_contains_cnf" };
  if (l3.payload.sd_hash !== (await sha256Base64Url(l2Jws))) return { accepted: false, reason: "l3_sd_hash_mismatch" };
  const amountMinor = Number(l3.payload.amount);
  const checked = viCheckConstraints(constraints, amountMinor, { isOpenMandate: true });
  return checked.satisfied ? { accepted: true, amountMinor } : { accepted: false, reason: checked.violations.join("; ") };
}

/** Port of `AmountRangeEvaluator` in the AP2 v0.2.0 Python SDK (upper bound). */
export function ap2CheckAmountRange(maxMinor: number, amountMinor: number): ReadonlyArray<string> {
  return amountMinor > maxMinor ? [`Amount ${amountMinor} exceeds maximum ${maxMinor}`] : [];
}

/** Port of `BudgetEvaluator` in the AP2 v0.2.0 Python SDK. Past spend is whatever the caller read earlier. */
export function ap2CheckBudget(maxMinor: number, amountMinor: number, pastSpendMinor: number): ReadonlyArray<string> {
  const total = pastSpendMinor + amountMinor;
  return total > maxMinor ? [`Cumulative spend ${total} exceeds budget limit ${maxMinor} (past spend: ${pastSpendMinor})`] : [];
}

/** Port of `create_payment_presentation` in the AP2 v0.2.0 sample: signs the caller's amount without evaluating constraints. */
export const ap2CreatePaymentPresentation = (amountMinor: number, agentKey: CryptoKey): Promise<string> =>
  signCompactEs256Jws({ vct: "mandate.payment.1", payment_amount: { amount: amountMinor, currency: "GBP" } }, agentKey, {
    typ: "kb-sd-jwt",
  });
