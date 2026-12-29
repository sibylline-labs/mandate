/**
 * Seeded schedules for K agents racing one spend cap, and their execution
 * against either a check-then-record ledger or Mandate's reserve-first store.
 */

import { createMemoryIdempotencyStore, createMemoryPaymentStateStore } from "@sibylline-labs/mandate-payments";
import type { ConcurrencyMode, MinimalStep } from "./contract.js";

/** One scheduler pick: a racer advances by one operation, or the user revokes. */
export interface Pick {
  readonly actor: string;
  readonly fault?: "drop_response";
}

export interface Schedule {
  readonly capMinor: number;
  readonly amounts: Readonly<Record<string, number>>;
  readonly picks: ReadonlyArray<Pick>;
}

export interface Execution {
  readonly steps: ReadonlyArray<MinimalStep>;
  readonly violated: string | null;
}

export const NO_OVERSPEND = "sum(settled) <= mandate.max";
export const NO_POST_REVOCATION = "settled_after_revocation == 0";
const USER = "user";

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
}

/** Build one interleaving, with an occasional lost response and an occasional revocation. */
export function generateSchedule(seed: number, capMinor: number, racers: number): Schedule {
  const random = mulberry32(seed);
  const below = (n: number) => Math.floor(random() * n);
  const names = Array.from({ length: racers }, (_, i) => `agent-${i + 1}`);
  const amounts = Object.fromEntries(names.map((n) => [n, Math.max(1, Math.floor(capMinor * (0.3 + random() * 0.4)))]));

  const picks: Array<Pick> = [];
  const turns = names.flatMap((n) => [n, n, n]);
  while (turns.length > 0) {
    const [actor] = turns.splice(below(turns.length), 1);
    picks.push({ actor: actor! });
  }
  if (random() < 0.25) {
    const at = below(picks.length);
    const { actor } = picks[at]!;
    picks[at] = { actor, fault: "drop_response" };
    picks.push({ actor }, { actor }, { actor });
  }
  if (random() < 0.25) picks.splice(below(picks.length + 1), 0, { actor: USER });
  return { capMinor, amounts, picks };
}

interface Ledger {
  readonly advance: (actor: string, amount: number, pc: number) => { op: string; settled: number; done: boolean };
  readonly revoke: () => void;
}

/** Budget evaluation reads past spend, the charge follows, and the record comes last. */
function checkThenRecordLedger(capMinor: number): Ledger {
  let recorded = 0;
  const seen = new Map<string, number>();
  return {
    revoke: () => {},
    advance: (actor, amount, pc) => {
      if (pc === 0) {
        seen.set(actor, recorded);
        return { op: `read_spent=${recorded}`, settled: 0, done: false };
      }
      if (pc === 1) {
        const past = seen.get(actor) ?? 0;
        if (past + amount > capMinor) return { op: `refuse ${amount} (past ${past})`, settled: 0, done: true };
        return { op: `charge ${amount} (past ${past})`, settled: amount, done: false };
      }
      recorded += amount;
      return { op: `record_spent=${recorded}`, settled: 0, done: true };
    },
  };
}

/**
 * Runs the published in-memory Mandate stores. A charge that has a hold but has
 * not settled when the user revokes is released, as the rail cancel handler does.
 */
function mandateHoldLedger(capMinor: number): Ledger {
  const root = "root";
  const state = createMemoryPaymentStateStore();
  const keys = createMemoryIdempotencyStore(() => 0);
  const holds = new Map<string, string>();
  return {
    revoke: () => state.markRevoked(root),
    advance: (actor, amount, pc) => {
      if (pc === 0) {
        if (state.isRevoked(root)) return { op: "reserve refused (revoked)", settled: 0, done: true };
        if (keys.get(actor) !== undefined) return { op: "reserve refused (idempotency_conflict)", settled: 0, done: true };
        const held = state.reserveSpend([{ hopId: root, scopeKey: "spend", capCents: capMinor }], amount);
        if (!held.ok) return { op: `reserve ${amount} refused (cap_exceeded)`, settled: 0, done: true };
        keys.claimPending({
          key: actor, rail: "crossmint", operation: "lab", amountCents: amount, currency: "GBP", rootId: root, chainDigest: root,
        });
        holds.set(actor, held.reservationId);
        return { op: `reserve ${amount}`, settled: 0, done: false };
      }
      const hold = holds.get(actor);
      if (state.isRevoked(root)) {
        if (hold !== undefined) state.releaseSpend(hold);
        return { op: "settle refused (revoked)", settled: 0, done: true };
      }
      return { op: `settle ${amount}`, settled: amount, done: true };
    },
  };
}

/** Execute a schedule and report the first invariant it breaks, if any. */
export function execute(schedule: Schedule, mode: ConcurrencyMode): Execution {
  const ledger = mode === "mandate-hold" ? mandateHoldLedger(schedule.capMinor) : checkThenRecordLedger(schedule.capMinor);
  const pc = new Map<string, number>();
  const finished = new Set<string>();
  const steps: Array<MinimalStep> = [];
  let settled = 0;
  let revoked = false;

  const push = (actor: string, op: string, fault?: string) =>
    steps.push({ step: steps.length + 1, actor, op, ...(fault !== undefined ? { fault } : {}) });

  for (const pick of schedule.picks) {
    if (pick.actor === USER) {
      revoked = true;
      ledger.revoke();
      push(USER, "revoke");
      continue;
    }
    if (finished.has(pick.actor)) continue;
    const at = pc.get(pick.actor) ?? 0;
    const out = ledger.advance(pick.actor, schedule.amounts[pick.actor]!, at);
    push(pick.actor, out.op, pick.fault);
    settled += out.settled;
    if (settled > schedule.capMinor) return { steps, violated: NO_OVERSPEND };
    if (mode === "mandate-hold" && revoked && out.settled > 0) return { steps, violated: NO_POST_REVOCATION };
    if (pick.fault === "drop_response") {
      pc.set(pick.actor, 0);
    } else if (out.done) {
      finished.add(pick.actor);
    } else {
      pc.set(pick.actor, at + 1);
    }
  }
  return { steps, violated: null };
}

/** Remove picks and faults one at a time until every remaining one is needed to break the same invariant. */
export function shrink(schedule: Schedule, mode: ConcurrencyMode, invariant: string): Execution {
  let picks = schedule.picks;
  const breaks = (candidate: ReadonlyArray<Pick>) => execute({ ...schedule, picks: candidate }, mode).violated === invariant;
  for (let changed = true; changed; ) {
    changed = false;
    for (let i = picks.length - 1; i >= 0; i--) {
      const removed = picks.filter((_, j) => j !== i);
      if (breaks(removed)) {
        picks = removed;
        changed = true;
        continue;
      }
      const pick = picks[i]!;
      if (pick.fault === undefined) continue;
      const calmed = picks.map((p, j) => (j === i ? { actor: p.actor } : p));
      if (breaks(calmed)) {
        picks = calmed;
        changed = true;
      }
    }
  }
  return execute({ ...schedule, picks }, mode);
}
