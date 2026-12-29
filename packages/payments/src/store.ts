/**
 * Pure in-memory reference implementations of `PaymentStateStore` and `IdempotencyStore`.
 *
 * Zero module-level mutable state (`create*` allocates fresh per-instance Maps/Sets),
 * zero I/O on construction, and synchronous atomic reservation across all hops in a chain.
 */

import type {
  ActiveRailResource,
  IdempotencyClaimResult,
  IdempotencyRecord,
  IdempotencyStore,
  PaymentStateStore,
  SpendHopBudget,
  SpendHopUse,
  SpendReservationResult,
} from "./types.js";

function bucketKey(hopId: string, scopeKey: string): string {
  return `${hopId}::${scopeKey}`;
}

/**
 * Create an in-memory `PaymentStateStore` enforcing per-hop cumulative spend ceilings,
 * local offline `max_uses`, root revocation state, and active rail resource tracking.
 */
export function createMemoryPaymentStateStore(): PaymentStateStore {
  const revokedRoots = new Set<string>();
  const spentByBucket = new Map<string, number>();
  const rootCaps = new Map<string, number>();
  const usesByHop = new Map<string, number>();
  const reservations = new Map<string, ReadonlyArray<{ readonly key: string; readonly amountCents: number }>>();
  const resources = new Map<string, ActiveRailResource>();
  const closedResourceIds = new Set<string>();
  let nextReservationSeq = 0;

  return {
    isRevoked: (rootId) => revokedRoots.has(rootId),
    markRevoked: (rootId) => {
      revokedRoots.add(rootId);
    },
    reserveSpend: (hops: ReadonlyArray<SpendHopBudget>, amountCents: number): SpendReservationResult => {
      // Phase 1: check EVERY hop before mutating ANY bucket (all-or-nothing)
      const uniqueBuckets: Array<{ readonly key: string; readonly hop: SpendHopBudget }> = [];
      const seen = new Set<string>();
      for (const hop of hops) {
        const key = bucketKey(hop.hopId, hop.scopeKey);
        if (seen.has(key)) continue;
        seen.add(key);
        const current = spentByBucket.get(key) ?? 0;
        if (current + amountCents > hop.capCents) {
          return { ok: false, hopId: hop.hopId, capCents: hop.capCents, spentCents: current };
        }
        uniqueBuckets.push({ key, hop });
      }

      // Phase 2: commit all hop reservations synchronously
      const entries: Array<{ readonly key: string; readonly amountCents: number }> = [];
      for (const { key } of uniqueBuckets) {
        spentByBucket.set(key, (spentByBucket.get(key) ?? 0) + amountCents);
        entries.push({ key, amountCents });
      }
      nextReservationSeq += 1;
      const reservationId = `res_${nextReservationSeq}`;
      reservations.set(reservationId, entries);
      return { ok: true, reservationId };
    },
    releaseSpend: (reservationId: string) => {
      const entries = reservations.get(reservationId);
      if (entries === undefined) return;
      reservations.delete(reservationId);
      for (const { key, amountCents } of entries) {
        const next = Math.max(0, (spentByBucket.get(key) ?? 0) - amountCents);
        if (next === 0) spentByBucket.delete(key);
        else spentByBucket.set(key, next);
      }
    },
    incrementUse: (hopId: string, maxUses: number) => {
      const current = usesByHop.get(hopId) ?? 0;
      if (current >= maxUses) return false;
      usesByHop.set(hopId, current + 1);
      return true;
    },
    incrementUses: (hops: ReadonlyArray<SpendHopUse>) => {
      const unique = new Map(hops.map((hop) => [hop.hopId, hop.maxUses]));
      for (const [hopId, maxUses] of unique) {
        if ((usesByHop.get(hopId) ?? 0) >= maxUses) return false;
      }
      for (const hopId of unique.keys()) usesByHop.set(hopId, (usesByHop.get(hopId) ?? 0) + 1);
      return true;
    },
    registerRootCap: (rootId: string, scopeKey: string, capCents: number) => {
      rootCaps.set(bucketKey(rootId, scopeKey), capCents);
    },
    getRootCap: (rootId: string, scopeKey: string) => rootCaps.get(bucketKey(rootId, scopeKey)),
    getHopSpent: (hopId: string, scopeKey: string) => spentByBucket.get(bucketKey(hopId, scopeKey)) ?? 0,
    registerResource: (resource: ActiveRailResource) => {
      closedResourceIds.delete(resource.resourceId);
      resources.set(resource.resourceId, resource);
    },
    listActiveResources: (rootId: string) =>
      [...resources.values()].filter((item) => item.rootId === rootId && !closedResourceIds.has(item.resourceId)),
    findResource: (resourceId: string) => resources.get(resourceId),
    markResourceClosed: (resourceId: string) => {
      closedResourceIds.add(resourceId);
    },
  };
}

/**
 * Create an in-memory write-reconcile-key-first `IdempotencyStore`.
 * Records every reconcile key BEFORE an upstream write runs so replays and
 * crashes never trigger silent duplicate card/credential issuance.
 */
export function createMemoryIdempotencyStore(now: () => number = () => Math.floor(Date.now() / 1000)): IdempotencyStore {
  const records = new Map<string, IdempotencyRecord>();

  return {
    claimPending: (input): IdempotencyClaimResult => {
      const existing = records.get(input.key);
      if (existing !== undefined) {
        return { ok: false, existing };
      }
      const at = now();
      records.set(input.key, {
        ...input,
        status: "pending",
        createdAt: at,
        updatedAt: at,
      });
      return { ok: true };
    },
    markIssued: (key, resourceId) => {
      const existing = records.get(key);
      if (existing === undefined) return;
      records.set(key, {
        ...existing,
        status: "issued",
        ...(resourceId !== undefined ? { resourceId } : {}),
        updatedAt: now(),
      });
    },
    markFailedPreIssuance: (key, errorCode) => {
      const existing = records.get(key);
      if (existing === undefined) return;
      records.set(key, {
        ...existing,
        status: "failed",
        errorCode,
        updatedAt: now(),
      });
    },
    markUncertain: (key, errorCode) => {
      const existing = records.get(key);
      if (existing === undefined) return;
      records.set(key, {
        ...existing,
        status: "uncertain",
        errorCode,
        updatedAt: now(),
      });
    },
    get: (key) => records.get(key),
  };
}
