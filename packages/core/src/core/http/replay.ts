/**
 * Bounded in-memory `ReplayStore` for HTTP PoP `jti` nonces.
 *
 * Pure ES2022, zero dependencies, lazy initialization (no work in constructor),
 * and strictly capped at `maxEntries` to prevent memory exhaustion on edge workers.
 * A store full of unexpired nonces refuses new ones: evicting one would let it be replayed.
 */

import type { MemoryReplayStore, MemoryReplayStoreOptions } from "./types.js";

const DEFAULT_MAX_ENTRIES = 10_000;

/**
 * Create a bounded in-memory `ReplayStore` suitable for single-instance servers,
 * local testing, and short-lived edge demonstrations. For multi-POP production
 * deployments, plug a shared store (such as a Durable Object or Redis `SET NX EX`).
 *
 * `consume` returns `false` for a repeated `jti` and, once `maxEntries` unexpired nonces are held,
 * for every new `jti` until one expires. Size `maxEntries` above peak requests per freshness window.
 */
export function createMemoryReplayStore(options: MemoryReplayStoreOptions = {}): MemoryReplayStore {
  const maxEntries =
    options.maxEntries !== undefined && Number.isSafeInteger(options.maxEntries) && options.maxEntries > 0
      ? options.maxEntries
      : DEFAULT_MAX_ENTRIES;
  const entries = new Map<string, number>();

  const pruneExpired = (now: number): void => {
    for (const [key, exp] of entries) {
      if (exp <= now) entries.delete(key);
    }
  };

  return {
    get size(): number {
      return entries.size;
    },

    clear(): void {
      entries.clear();
    },

    consume(jti: string, expiresAt: number, nowOverride?: number): boolean {
      if (typeof jti !== "string" || jti.length === 0 || !Number.isFinite(expiresAt)) {
        return false;
      }
      const now = nowOverride ?? options.now?.() ?? Math.floor(Date.now() / 1000);
      if (!Number.isFinite(now)) return false;

      const existing = entries.get(jti);
      if (existing !== undefined) {
        if (existing > now) return false;
        entries.delete(jti);
      }

      if (entries.size >= maxEntries) {
        pruneExpired(now);
      }
      if (entries.size >= maxEntries) {
        return false;
      }

      entries.set(jti, expiresAt);
      return true;
    },
  };
}
