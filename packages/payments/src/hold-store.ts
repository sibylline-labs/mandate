/**
 * `SpendHoldStore` over the core spend ledger, which owns every hold's state and every cap.
 *
 * The ledger counts money only, so this store keeps counters of its own beside it, in buckets
 * whose `settled` is the count: the uses spent on each hop, the retransmissions answered with each
 * hold, and whether a hold was withdrawn. A use outlives its hold; only `abort` gives one back.
 */

import {
  createMemorySpendStore,
  createSpendLedger,
  SPEND_HOLD_TTL_MAX,
  type SpendHold,
  type SpendLedgerStore,
} from "@sibylline-labs/mandate";
import type { SpendHoldRequest, SpendHoldResult, SpendHoldStore } from "./card-types.js";

export interface LedgerSpendHoldStoreOptions {
  /** `createSqlSpendStore(ctx.storage)` in a Durable Object named by `rootId`. */
  readonly store: SpendLedgerStore;
  /** Epoch seconds from the store's own host. Defaults to the system clock. */
  readonly now?: () => number;
}

export interface LedgerSpendHoldStore extends SpendHoldStore {
  readonly reserve: (request: SpendHoldRequest) => SpendHoldResult;
  /** Turn a live hold into permanent spend, optionally for less than was held. True only for the call that did it. */
  readonly capture: (rootId: string, holdId: string, amountCents?: number) => boolean;
  /** Give a live hold's amount back to every hop. Its use stays spent. True only for the call that did it. */
  readonly release: (rootId: string, holdId: string) => boolean;
  readonly abort: (rootId: string, holdId: string) => boolean;
  /** Refuse the root for good and end its live holds, which can then no longer be captured. */
  readonly revokeRoot: (rootId: string) => void;
}

export type MemorySpendHoldStore = LedgerSpendHoldStore;

const USES_SCOPE = "max_uses";
const repeatsOf = (hold: SpendHold): string => `repeats:${hold.hold_id}`;
const withdrawnOf = (hold: SpendHold): string => `withdrawn:${hold.hold_id}`;
/** The authorizer has already checked every hop's expiry, so the ledger gets the last date it accepts. */
const NO_EXPIRY = 253_402_300_799;

const refused = (code: Extract<SpendHoldResult, { ok: false }>["code"]): SpendHoldResult => ({ ok: false, code });
const held = (hold: SpendHold, replayed: boolean): SpendHoldResult => ({ ok: true, expiresAt: hold.expires_at, replayed });

/** Back the card authorizer's holds with any core ledger store. Does no I/O until the first call. */
export function createLedgerSpendHoldStore(options: LedgerSpendHoldStoreOptions): LedgerSpendHoldStore {
  const { store } = options;
  const ledger = createSpendLedger(options);

  const countOf = (mandateId: string, scope: string): number => store.getBucket(mandateId, scope)?.settled ?? 0;

  /** Move a counter by one. Called inside a transaction, so a throw also undoes the hold it belongs to. */
  const count = (mandateId: string, scope: string, by: 1 | -1, max: number): void => {
    const settled = countOf(mandateId, scope) + by;
    if (!Number.isSafeInteger(max) || settled < 0 || settled > max) throw new Error("spend hold store: count out of range");
    store.putBucket({ mandate_id: mandateId, scope, max, settled, held: 0 });
  };

  return {
    reserve: (request) =>
      store.transaction(() => {
        if (store.isRevoked(request.rootId)) return refused("revoked");
        // Root last: the ledger scopes idempotency keys to the last hop, and hold IDs are unique per root.
        const hops = [...request.hops].reverse();
        const scope = `${request.chainDigest} ${request.scope}`;

        const prior = ledger.findHold(request.rootId, request.holdId);
        if (prior?.status === "captured" && prior.scope === scope) return held(prior, true);
        const maxUses = new Map(hops.map((hop) => [hop.hopId, hop.maxUses]));
        if (prior === undefined && [...maxUses].some(([hopId, max]) => countOf(hopId, USES_SCOPE) >= max)) {
          return refused("exhausted");
        }

        const result = ledger.reserve({
          plan: {
            scope,
            amount: request.amountCents,
            exp: NO_EXPIRY,
            budgets: hops.map((hop) => ({ mandate_id: hop.hopId, scope: hop.scopeKey, max: hop.capCents })),
          },
          idempotency_key: request.holdId,
          ttl_seconds: Math.min(request.expiresAt - request.now, SPEND_HOLD_TTL_MAX),
        });
        if (result._tag !== "refused") {
          if (result.replayed) count(request.rootId, repeatsOf(result.hold), 1, Number.MAX_SAFE_INTEGER);
          else for (const [hopId, max] of maxUses) count(hopId, USES_SCOPE, 1, max);
          return held(result.hold, result.replayed);
        }
        switch (result.code) {
          case "revoked":
          case "cap_exceeded":
            return refused(result.code);
          case "idempotency_conflict":
          case "hold_not_active":
          case "hold_expired":
            return refused("hold_conflict");
          default:
            throw new Error(`spend hold store: malformed request (${result.code})`);
        }
      }),
    capture: (rootId, holdId, amountCents) => {
      const hold = ledger.findHold(rootId, holdId);
      if (hold === undefined) return false;
      const result = ledger.capture({ hold_id: hold.hold_id, ...(amountCents !== undefined ? { amount: amountCents } : {}) });
      return result._tag === "captured" && !result.replayed;
    },
    release: (rootId, holdId) => {
      const hold = ledger.findHold(rootId, holdId);
      if (hold === undefined) return false;
      const result = ledger.release(hold.hold_id);
      return result._tag === "released" && !result.replayed;
    },
    abort: (rootId, holdId) =>
      store.transaction(() => {
        const hold = ledger.findHold(rootId, holdId);
        if (hold === undefined || (hold.status !== "active" && hold.status !== "expired")) return false;
        if (countOf(rootId, repeatsOf(hold)) > 0) {
          count(rootId, repeatsOf(hold), -1, Number.MAX_SAFE_INTEGER);
          return false;
        }
        if (countOf(rootId, withdrawnOf(hold)) > 0) return false;
        // Lapsing already freed the money, but the use is still owed.
        const freed = ledger.release(hold.hold_id);
        if (freed._tag === "refused" && freed.code !== "hold_expired") return false;
        count(rootId, withdrawnOf(hold), 1, 1);
        for (const hopId of new Set(hold.budgets.map((b) => b.mandate_id))) {
          count(hopId, USES_SCOPE, -1, store.getBucket(hopId, USES_SCOPE)?.max ?? 0);
        }
        return true;
      }),
    revokeRoot: (rootId) => {
      ledger.revoke([rootId]);
    },
  };
}

/** Holds for tests, demos, and single-process servers. Its clock is the latest request's `now`. */
export function createMemorySpendHoldStore(): MemorySpendHoldStore {
  let now = 0;
  const holds = createLedgerSpendHoldStore({ store: createMemorySpendStore(), now: () => now });
  return {
    ...holds,
    reserve: (request) => {
      now = request.now;
      return holds.reserve(request);
    },
  };
}
