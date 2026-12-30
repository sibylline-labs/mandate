/**
 * Spend holds: cumulative integer minor-unit caps over a mandate's delegation line.
 *
 * Every hop (the root, each ancestor and the presented mandate) owns one bucket per capped
 * scope. A spend is charged to every bucket whose scope describes it, and `settled + held <= max`
 * holds on every bucket after every operation.
 */

import type { SpendHoldRefusal } from "../errors/index.js";

export const SPEND_HOLD_STATUSES = ["active", "captured", "released", "expired", "revoked"] as const;
export type SpendHoldStatus = (typeof SPEND_HOLD_STATUSES)[number];

export const SPEND_HOLD_TTL_DEFAULT = 900;
export const SPEND_HOLD_TTL_MAX = 2_678_400;
/** The most overdue holds one `reserve` or `expire` call ends. */
export const SPEND_HOLD_SWEEP_MAX = 100;

/** `max` is the integer cap inside `scope`, a signed literal that describes the spend. */
export interface SpendCap {
  readonly scope: string;
  readonly max: number;
}

/** One cap on one hop. A hop with several matching caps has one budget for each. */
export interface SpendBudget extends SpendCap {
  readonly mandate_id: string;
}

export interface SpendBucket extends SpendBudget {
  readonly settled: number;
  readonly held: number;
}

/** What a requested scope would spend, and every budget it draws on, root first. */
export interface SpendPlan {
  readonly scope: string;
  readonly amount: number;
  /** Epoch seconds at which the first hop on the line expires. */
  readonly exp: number;
  readonly budgets: ReadonlyArray<SpendBudget>;
}

export interface SpendHold {
  readonly hold_id: string;
  /** The presented mandate: the last hop of `budgets`. */
  readonly mandate_id: string;
  readonly idempotency_key: string;
  readonly scope: string;
  readonly amount: number;
  readonly captured_amount: number;
  readonly status: SpendHoldStatus;
  readonly created_at: number;
  readonly expires_at: number;
  readonly ended_at: number | null;
  readonly budgets: ReadonlyArray<SpendBudget>;
}

export interface SpendReserveInput {
  readonly plan: SpendPlan;
  /** Unique per presented mandate. A retry with the same key returns the first hold. */
  readonly idempotency_key: string;
  readonly ttl_seconds?: number;
}

export interface SpendCaptureInput {
  readonly hold_id: string;
  /** Defaults to the held amount. A smaller capture frees the remainder. */
  readonly amount?: number;
}

/** `replayed` is true when an earlier call already did this: do not move money again. */
export interface SpendHoldGranted {
  readonly _tag: "held" | "captured" | "released";
  readonly hold: SpendHold;
  readonly replayed: boolean;
}

export type SpendLedgerResult = SpendHoldGranted | SpendHoldRefusal;

/**
 * Synchronous storage port. `transaction` must run `fn` with no other operation on the same
 * store interleaved, and must undo its writes when `fn` throws. Transactions nest: an outer throw
 * also undoes what an inner transaction finished. A store reached over an `await`
 * cannot implement this port, which is what keeps a check and its write inseparable.
 */
export interface SpendLedgerStore {
  readonly transaction: <T>(fn: () => T) => T;
  readonly getBucket: (mandateId: string, scope: string) => SpendBucket | undefined;
  readonly putBucket: (bucket: SpendBucket) => void;
  readonly getHold: (holdId: string) => SpendHold | undefined;
  readonly findHold: (mandateId: string, idempotencyKey: string) => SpendHold | undefined;
  readonly putHold: (hold: SpendHold) => void;
  /** Active holds with `expires_at <= at`, earliest first. */
  readonly listDue: (at: number, limit: number) => ReadonlyArray<SpendHold>;
  /** Every active hold with `mandateId` anywhere on its line. */
  readonly listActiveOn: (mandateId: string) => ReadonlyArray<SpendHold>;
  /** The earliest `expires_at` of an active hold, or `null`. */
  readonly nextExpiry: () => number | null;
  readonly isRevoked: (mandateId: string) => boolean;
  readonly markRevoked: (mandateId: string, at: number) => void;
}

export interface SpendLedgerOptions {
  readonly store: SpendLedgerStore;
  /** Epoch seconds from the store's own host, never from the caller. */
  readonly now?: () => number;
  readonly newId?: () => string;
}

export interface SpendLedger {
  readonly reserve: (input: SpendReserveInput) => SpendLedgerResult;
  readonly capture: (input: SpendCaptureInput) => SpendLedgerResult;
  readonly release: (holdId: string) => SpendLedgerResult;
  /** End overdue holds and free their money. Returns the holds this call ended. */
  readonly expire: (limit?: number) => ReadonlyArray<SpendHold>;
  /** Block the mandates for good and end every active hold below them. Returns the holds ended. */
  readonly revoke: (mandateIds: ReadonlyArray<string>) => ReadonlyArray<SpendHold>;
  readonly getHold: (holdId: string) => SpendHold | undefined;
  readonly findHold: (mandateId: string, idempotencyKey: string) => SpendHold | undefined;
  readonly balance: (mandateId: string, scope: string) => SpendBucket | undefined;
  readonly nextExpiry: () => number | null;
}
