/**
 * Bounded in-process `max_uses` accounting for verified Tier 1 offline chains.
 *
 * Every hop is counted under its own canonical digest, so calls made by an agent and by
 * everyone it delegated to draw on the same budget. Counters live in one verifier instance.
 */

import {
  canonicalJson,
  sha256Base64Url,
  type MandateOfflineLinkPayload,
  type MandateRootRequest,
} from "@sibylline-labs/mandate";

/** Hop counters one verifier holds when `offline.maxLocalUseEntries` is not set. */
export const DEFAULT_MAX_LOCAL_USE_ENTRIES = 10_000;

export interface OfflineHopUse {
  readonly hopId: string;
  readonly maxUses: number;
  readonly exp: number;
}

export interface OfflineUseRefusal {
  readonly code: "exhausted" | "expired" | "offline_use_capacity";
  readonly detail: string;
}

export interface OfflineUseStore {
  /**
   * Charge one use to every hop, or refuse and charge none. Synchronous, so no other call can
   * run between the check and the charge.
   */
  readonly consume: (hops: ReadonlyArray<OfflineHopUse>, now: number) => OfflineUseRefusal | null;
}

/** List root, links and leaf of a verified chain, each keyed by its canonical digest. */
export async function offlineHopUses(verified: {
  readonly rootDigest: string;
  readonly root: MandateRootRequest;
  readonly links: ReadonlyArray<MandateOfflineLinkPayload>;
}): Promise<ReadonlyArray<OfflineHopUse>> {
  const { rootDigest, root, links } = verified;
  const hops: Array<OfflineHopUse> = [{ hopId: rootDigest, maxUses: root.max_uses, exp: root.exp }];
  for (const [i, link] of links.entries()) {
    // The verifier has already matched each `parent_digest` to its parent, so only the leaf needs hashing.
    const hopId = links[i + 1]?.parent_digest ?? (await sha256Base64Url(canonicalJson(link)));
    hops.push({ hopId, maxUses: link.max_uses, exp: link.exp });
  }
  return hops;
}

export function createOfflineUseStore(maxEntries: number = DEFAULT_MAX_LOCAL_USE_ENTRIES): OfflineUseStore {
  const counters = new Map<string, { readonly uses: number; readonly exp: number }>();
  let prunedThrough = Number.NEGATIVE_INFINITY;

  const usesOf = (hopId: string): number => counters.get(hopId)?.uses ?? 0;
  // Written so that a NaN limit refuses instead of removing the bound.
  const fits = (added: number): boolean => counters.size + added <= maxEntries;

  const pruneExpired = (now: number): void => {
    if (now <= prunedThrough) return;
    for (const [hopId, counter] of counters) {
      if (counter.exp <= now) counters.delete(hopId);
    }
    prunedThrough = now;
  };

  return {
    consume: (hops, now) => {
      // A call verified before `exp` can arrive after its counter was pruned. Its use count is gone, so refuse it.
      const expiredThrough = Math.max(now, prunedThrough);
      if (hops.some((hop) => hop.exp <= expiredThrough)) {
        return { code: "expired", detail: "Offline mandate expired before its use was recorded" };
      }
      if (hops.some((hop) => usesOf(hop.hopId) >= hop.maxUses)) {
        return { code: "exhausted", detail: "Offline mandate local max_uses budget exhausted" };
      }

      const added = hops.filter((hop) => !counters.has(hop.hopId)).length;
      if (!fits(added)) pruneExpired(now);
      if (!fits(added)) {
        return { code: "offline_use_capacity", detail: "Offline max_uses store is full of unexpired mandates" };
      }

      for (const { hopId, exp } of hops) counters.set(hopId, { uses: usesOf(hopId) + 1, exp });
      return null;
    },
  };
}
