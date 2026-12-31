import type { SpendLedgerStore } from "../../../packages/core/dist/index.js";

export interface TreeNode {
  readonly id: string;
  readonly parent: number;
  readonly max: number;
  readonly exp: number;
}
export interface Purchase {
  readonly key: string;
  readonly node: number;
  readonly amount: number;
  readonly ttl: number;
}
export interface Op {
  readonly op: "reserve" | "capture" | "release" | "expire" | "clock" | "revoke" | "flood" | "malformed";
  readonly actor: string;
  readonly p?: number;
  readonly node?: number;
  readonly amount?: number;
  readonly delta?: number;
  readonly count?: number;
  readonly fault?: string;
}
export interface Schedule {
  readonly seed: number;
  readonly tree: ReadonlyArray<TreeNode>;
  readonly purchases: ReadonlyArray<Purchase>;
  readonly ops: ReadonlyArray<Op>;
}
export interface LedgerRun {
  /** One line per op: its result, then every balance. */
  readonly trace: ReadonlyArray<string>;
  readonly digest: string;
  readonly violations: ReadonlyArray<string>;
  readonly hazards: Readonly<Record<string, number>>;
}
export const FAULTS: ReadonlyArray<string>;
export function generateSchedule(seed: number): Schedule;
export function faultyStore(store: SpendLedgerStore, fault: string): SpendLedgerStore;
export function runSchedule(mandate: unknown, schedule: Schedule, store: SpendLedgerStore): LedgerRun;
export function runLedgerSeed(mandate: unknown, seed: number, store: SpendLedgerStore): LedgerRun;
export function shrinkSchedule(schedule: Schedule, fails: (candidate: Schedule) => boolean): Schedule;
