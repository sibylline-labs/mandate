/**
 * Atomic spend-hold ledger: `active -> captured | released | expired | revoked`.
 *
 * Each operation is one synchronous store transaction that re-reads everything it relies on.
 * Ended is final: expiry is written in the transaction that frees the money, so a clock that
 * later runs backwards cannot revive the hold. Until then the money stays held.
 */

import { isNumericDate } from "../claims/index.js";
import { generateUlid } from "../encoding/index.js";
import { holdsMandateBearer, type SpendHoldRefusal, type SpendHoldRefusalCode } from "../errors/index.js";
import {
  SPEND_HOLD_SWEEP_MAX,
  SPEND_HOLD_TTL_DEFAULT,
  SPEND_HOLD_TTL_MAX,
  type SpendBucket,
  type SpendHold,
  type SpendHoldGranted,
  type SpendHoldStatus,
  type SpendLedger,
  type SpendLedgerOptions,
  type SpendPlan,
} from "./types.js";

const KEY_RE = /^[A-Za-z0-9._:/-]{1,255}$/;

const refused = (code: SpendHoldRefusalCode): SpendHoldRefusal => ({ _tag: "refused", code });
const granted = (_tag: SpendHoldGranted["_tag"], hold: SpendHold, replayed: boolean): SpendHoldGranted => ({ _tag, hold, replayed });

const isAmount = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 1;
const isText = (v: unknown): v is string => typeof v === "string" && v.length > 0 && !holdsMandateBearer(v);

function isPlan(plan: SpendPlan): boolean {
  if (typeof plan !== "object" || plan === null || !Array.isArray(plan.budgets)) return false;
  // A bucket listed twice would be checked twice but charged once.
  const buckets = new Set<string>();
  for (const b of plan.budgets) {
    if (!isText(b?.mandate_id) || !isText(b.scope) || !isAmount(b.max)) return false;
    buckets.add(JSON.stringify([b.mandate_id, b.scope]));
  }
  return buckets.size > 0 && buckets.size === plan.budgets.length && isText(plan.scope) && isAmount(plan.amount) && isNumericDate(plan.exp);
}

/** Why a hold that is no longer active cannot be used. */
const ENDED_CODE: Readonly<Record<Exclude<SpendHoldStatus, "active">, SpendHoldRefusalCode>> = {
  captured: "hold_not_active",
  released: "hold_not_active",
  expired: "hold_expired",
  revoked: "revoked",
};

/** Create a ledger over a synchronous store. Does no I/O until the first operation. */
export function createSpendLedger(options: SpendLedgerOptions): SpendLedger {
  const { store } = options;
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const newId = options.newId ?? generateUlid;

  const bucketOf = (mandateId: string, scope: string): SpendBucket => {
    const bucket = store.getBucket(mandateId, scope);
    if (bucket === undefined) throw new Error("spend ledger: a hold has no bucket");
    return bucket;
  };

  /** End an active hold, moving `captured` to settled and freeing the rest on every hop. */
  const end = (hold: SpendHold, status: Exclude<SpendHoldStatus, "active">, at: number, captured = 0): SpendHold => {
    for (const { mandate_id, scope } of hold.budgets) {
      const bucket = bucketOf(mandate_id, scope);
      store.putBucket({ ...bucket, held: bucket.held - hold.amount, settled: bucket.settled + captured });
    }
    const ended: SpendHold = { ...hold, status, captured_amount: captured, ended_at: at };
    store.putHold(ended);
    return ended;
  };

  const sweep = (at: number, limit: number): ReadonlyArray<SpendHold> =>
    store.listDue(at, limit).map((hold) => end(hold, "expired", at));

  /** The active hold, or the refusal; ends the hold first when revocation or time has passed it. */
  const live = (hold: SpendHold, at: number): SpendHold | SpendHoldRefusal => {
    if (hold.status !== "active") return refused(ENDED_CODE[hold.status]);
    if (hold.budgets.some((b) => store.isRevoked(b.mandate_id))) {
      end(hold, "revoked", at);
      return refused("revoked");
    }
    if (at >= hold.expires_at) {
      end(hold, "expired", at);
      return refused("hold_expired");
    }
    return hold;
  };

  return {
    reserve: ({ plan, idempotency_key: key, ttl_seconds: ttl = SPEND_HOLD_TTL_DEFAULT }) => {
      if (!isPlan(plan) || typeof key !== "string" || !KEY_RE.test(key) || !isText(key)) return refused("invalid_spend");
      if (!isAmount(ttl) || ttl > SPEND_HOLD_TTL_MAX) return refused("invalid_spend");
      const mandateId = plan.budgets[plan.budgets.length - 1]!.mandate_id;

      return store.transaction(() => {
        const at = now();
        const prior = store.findHold(mandateId, key);
        if (prior !== undefined) {
          if (prior.scope !== plan.scope || prior.amount !== plan.amount) return refused("idempotency_conflict");
          const hold = live(prior, at);
          return "code" in hold ? hold : granted("held", hold, true);
        }
        if (plan.budgets.some((b) => store.isRevoked(b.mandate_id))) return refused("revoked");
        if (at >= plan.exp) return refused("expired");
        sweep(at, SPEND_HOLD_SWEEP_MAX);

        const buckets = plan.budgets.map((b) => store.getBucket(b.mandate_id, b.scope) ?? { ...b, settled: 0, held: 0 });
        if (buckets.some((bucket, i) => bucket.max !== plan.budgets[i]!.max)) return refused("invalid_spend");
        // Compared by subtraction: the sum of three safe integers may not be one.
        if (buckets.some((b) => plan.amount > b.max - b.settled - b.held)) return refused("cap_exceeded");

        for (const bucket of buckets) store.putBucket({ ...bucket, held: bucket.held + plan.amount });
        const hold: SpendHold = {
          hold_id: newId(),
          mandate_id: mandateId,
          idempotency_key: key,
          scope: plan.scope,
          amount: plan.amount,
          captured_amount: 0,
          status: "active",
          created_at: at,
          expires_at: Math.min(at + ttl, plan.exp),
          ended_at: null,
          budgets: plan.budgets.map(({ mandate_id, scope, max }) => ({ mandate_id, scope, max })),
        };
        store.putHold(hold);
        return granted("held", hold, false);
      });
    },

    capture: ({ hold_id, amount }) =>
      store.transaction(() => {
        const hold = store.getHold(hold_id);
        if (hold === undefined) return refused("unknown_hold");
        const captured = amount === undefined ? hold.amount : amount;
        if (!isAmount(captured)) return refused("invalid_spend");
        if (hold.status === "captured" && hold.captured_amount === captured) return granted("captured", hold, true);
        const at = now();
        const active = live(hold, at);
        if ("code" in active) return active;
        if (captured > active.amount) return refused("capture_exceeds_hold");
        return granted("captured", end(active, "captured", at, captured), false);
      }),

    release: (holdId) =>
      store.transaction(() => {
        const hold = store.getHold(holdId);
        if (hold === undefined) return refused("unknown_hold");
        if (hold.status === "released") return granted("released", hold, true);
        const at = now();
        const active = live(hold, at);
        return "code" in active ? active : granted("released", end(active, "released", at), false);
      }),

    expire: (limit = SPEND_HOLD_SWEEP_MAX) =>
      isAmount(limit) ? store.transaction(() => sweep(now(), Math.min(limit, SPEND_HOLD_SWEEP_MAX))) : [],

    revoke: (mandateIds) =>
      store.transaction(() => {
        const at = now();
        const ended: Array<SpendHold> = [];
        for (const id of new Set(mandateIds)) {
          store.markRevoked(id, at);
          for (const hold of store.listActiveOn(id)) ended.push(end(hold, "revoked", at));
        }
        return ended;
      }),

    getHold: (holdId) => store.getHold(holdId),
    findHold: (mandateId, key) => store.findHold(mandateId, key),
    balance: (mandateId, scope) => store.getBucket(mandateId, scope),
    nextExpiry: () => store.nextExpiry(),
  };
}
