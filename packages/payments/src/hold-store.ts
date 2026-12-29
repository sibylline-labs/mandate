/** In-memory `SpendHoldStore` for tests, demos, and single-process servers. */

import type { SpendHoldRequest, SpendHoldStore } from "./card-types.js";

export interface MemorySpendHoldStore extends SpendHoldStore {
  /** Turn a hold into permanent spend, optionally for less than was held. */
  readonly capture: (rootId: string, holdId: string, amountCents?: number) => boolean;
  /** Give an uncaptured hold's amount back to every hop. Its use stays spent. */
  readonly release: (rootId: string, holdId: string) => boolean;
  readonly revokeRoot: (rootId: string) => void;
}

interface HoldRecord {
  readonly request: SpendHoldRequest;
  readonly state: "held" | "captured" | "released";
  readonly amountCents: number;
}

const isLive = (hold: HoldRecord, now: number): boolean =>
  hold.state === "captured" || (hold.state === "held" && now < hold.request.expiresAt);

/** Create an empty store. `reserve` runs without awaiting, so racing calls cannot interleave. */
export function createMemorySpendHoldStore(): MemorySpendHoldStore {
  const holdsByRoot = new Map<string, Map<string, HoldRecord>>();
  const revoked = new Set<string>();

  return {
    reserve: (request) => {
      if (revoked.has(request.rootId)) return { ok: false, code: "revoked" };
      const holds = holdsByRoot.get(request.rootId) ?? new Map<string, HoldRecord>();

      const existing = holds.get(request.holdId);
      if (existing !== undefined) {
        const same =
          existing.request.chainDigest === request.chainDigest &&
          existing.request.scope === request.scope &&
          isLive(existing, request.now);
        return same
          ? { ok: true, expiresAt: existing.request.expiresAt, replayed: true }
          : { ok: false, code: "hold_conflict" };
      }

      for (const hop of request.hops) {
        let spent = 0;
        let uses = 0;
        for (const hold of holds.values()) {
          const match = hold.request.hops.find((item) => item.hopId === hop.hopId);
          if (match === undefined) continue;
          uses += 1;
          if (match.scopeKey === hop.scopeKey && isLive(hold, request.now)) spent += hold.amountCents;
        }
        if (spent + request.amountCents > hop.capCents) return { ok: false, code: "cap_exceeded" };
        if (uses >= hop.maxUses) return { ok: false, code: "exhausted" };
      }

      holds.set(request.holdId, { request, state: "held", amountCents: request.amountCents });
      holdsByRoot.set(request.rootId, holds);
      return { ok: true, expiresAt: request.expiresAt, replayed: false };
    },
    capture: (rootId, holdId, amountCents) => {
      const hold = holdsByRoot.get(rootId)?.get(holdId);
      const amount = amountCents ?? hold?.amountCents ?? 0;
      if (hold?.state !== "held" || !Number.isSafeInteger(amount) || amount < 1 || amount > hold.amountCents) return false;
      holdsByRoot.get(rootId)!.set(holdId, { ...hold, state: "captured", amountCents: amount });
      return true;
    },
    release: (rootId, holdId) => {
      const hold = holdsByRoot.get(rootId)?.get(holdId);
      if (hold?.state !== "held") return false;
      holdsByRoot.get(rootId)!.set(holdId, { ...hold, state: "released" });
      return true;
    },
    revokeRoot: (rootId) => {
      revoked.add(rootId);
    },
  };
}
