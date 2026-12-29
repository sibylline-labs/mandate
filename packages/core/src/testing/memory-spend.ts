/**
 * Spend-hold doors for `createMemoryAuthority()`: the presented handle picks the line, and the
 * ledger call that follows the last await decides.
 */

import { planSpend, type MandateRefusalCode } from "../core/index.js";
import type { MemorySpendCtx, MemorySpendDoors } from "./memory-types.js";

const refused = (code: MandateRefusalCode) => ({ _tag: "refused", code }) as const;

export function createMemorySpendDoors(ctx: MemorySpendCtx): MemorySpendDoors {
  /** The presented node owns the hold, or the refusal. Revocation and expiry are the ledger's call. */
  const ownHold = async (handle: string, session: string, holdId: string): Promise<MandateRefusalCode | boolean> => {
    const node = ctx.nodeOf(await ctx.present(handle), session);
    if (typeof node === "string") return node;
    return ctx.ledger.getHold(holdId)?.mandate_id === node.claims.id;
  };

  return {
    /** A new hold also spends one use on every hop, so `max_uses` still bounds how many purchases are made. */
    reserveSpend: async ({ handle, session, scope, idempotency_key, ttl_seconds }) => {
      const handleHash = await ctx.present(handle);

      const admitted = ctx.admit(handleHash, session, ctx.now());
      if (typeof admitted === "string") return refused(admitted);
      const line = ctx.lineOf(admitted);
      const plan = planSpend(line.map((n) => n.claims), scope, ctx.narrowsCtx);
      if (plan === null) return refused("not_covered");
      const isRetry = ctx.ledger.findHold(admitted.claims.id, idempotency_key) !== undefined;
      if (!isRetry && ctx.remainingOn(line) === 0) return refused("exhausted");

      const result = ctx.ledger.reserve({ plan, idempotency_key, ...(ttl_seconds !== undefined ? { ttl_seconds } : {}) });
      if (result._tag === "held" && !result.replayed) {
        admitted.holder = session;
        for (const n of line) n.usesSpent += 1;
      }
      return result;
    },

    captureSpend: async ({ handle, session, hold_id, amount }) => {
      const own = await ownHold(handle, session, hold_id);
      if (typeof own === "string") return refused(own);
      if (!own) return { _tag: "refused", code: "unknown_hold" };
      return ctx.ledger.capture({ hold_id, ...(amount !== undefined ? { amount } : {}) });
    },

    releaseSpend: async ({ handle, session, hold_id }) => {
      const own = await ownHold(handle, session, hold_id);
      if (typeof own === "string") return refused(own);
      return own ? ctx.ledger.release(hold_id) : { _tag: "refused", code: "unknown_hold" };
    },
  };
}
