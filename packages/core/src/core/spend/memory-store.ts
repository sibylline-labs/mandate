/**
 * In-memory `SpendLedgerStore` for tests and single-process servers. State dies with the process,
 * so a deployed authority uses a durable store such as `createSqlSpendStore`.
 */

import type { SpendBucket, SpendHold, SpendLedgerStore } from "./types.js";

const keyOf = (a: string, b: string): string => JSON.stringify([a, b]);

/** Stored rows are frozen copies, so a caller that edits a returned hold cannot move money. */
const frozenHold = (hold: SpendHold): SpendHold =>
  Object.freeze({ ...hold, budgets: Object.freeze(hold.budgets.map((b) => Object.freeze({ ...b }))) });

/** Create an empty store. Synchronous JavaScript cannot interleave, so `transaction` only undoes on throw. */
export function createMemorySpendStore(): SpendLedgerStore {
  const buckets = new Map<string, SpendBucket>();
  const holds = new Map<string, SpendHold>();
  const byKey = new Map<string, string>();
  const active = new Set<string>();
  const revoked = new Set<string>();
  const undo: Array<() => void> = [];
  let depth = 0;

  const activeHolds = (): Array<SpendHold> => [...active].map((id) => holds.get(id)!);

  return {
    transaction: (fn) => {
      const mark = undo.length;
      depth += 1;
      try {
        return fn();
      } catch (err) {
        while (undo.length > mark) undo.pop()!();
        throw err;
      } finally {
        depth -= 1;
        if (depth === 0) undo.length = 0;
      }
    },
    getBucket: (mandateId, scope) => buckets.get(keyOf(mandateId, scope)),
    putBucket: (bucket) => {
      const key = keyOf(bucket.mandate_id, bucket.scope);
      const prior = buckets.get(key);
      undo.push(() => (prior === undefined ? buckets.delete(key) : buckets.set(key, prior)));
      buckets.set(key, Object.freeze({ ...bucket }));
    },
    getHold: (holdId) => holds.get(holdId),
    findHold: (mandateId, idempotencyKey) => {
      const id = byKey.get(keyOf(mandateId, idempotencyKey));
      return id === undefined ? undefined : holds.get(id);
    },
    putHold: (hold) => {
      const key = keyOf(hold.mandate_id, hold.idempotency_key);
      const prior = holds.get(hold.hold_id);
      undo.push(() => {
        if (prior === undefined) {
          holds.delete(hold.hold_id);
          byKey.delete(key);
          active.delete(hold.hold_id);
        } else {
          holds.set(hold.hold_id, prior);
          if (prior.status === "active") active.add(hold.hold_id);
        }
      });
      holds.set(hold.hold_id, frozenHold(hold));
      byKey.set(key, hold.hold_id);
      if (hold.status === "active") active.add(hold.hold_id);
      else active.delete(hold.hold_id);
    },
    listDue: (at, limit) =>
      activeHolds()
        .filter((hold) => hold.expires_at <= at)
        .sort((a, b) => a.expires_at - b.expires_at)
        .slice(0, limit),
    listActiveOn: (mandateId) => activeHolds().filter((hold) => hold.budgets.some((b) => b.mandate_id === mandateId)),
    nextExpiry: () => activeHolds().reduce<number | null>((min, h) => (min === null || h.expires_at < min ? h.expires_at : min), null),
    isRevoked: (mandateId) => revoked.has(mandateId),
    markRevoked: (mandateId) => {
      if (revoked.has(mandateId)) return;
      undo.push(() => revoked.delete(mandateId));
      revoked.add(mandateId);
    },
  };
}
