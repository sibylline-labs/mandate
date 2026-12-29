import type { Sql } from "apps";
import {
  createPaymentMandateGate,
  type ActiveRailResource,
  type PaymentCurrency,
  type PaymentGate,
  type PaymentRailKind,
  type PaymentStateStore,
  type SpendHopBudget,
  type SpendHopUse,
} from "@sibylline-labs/mandate-payments";
import type { RuntimeConfig, SqlRowBase } from "./config.js";
import { createSqliteIdempotencyStore } from "./idempotency-store.js";
import { briefRefContains, MANDATE_PAY_REGISTRY } from "./scopes.js";

interface SpendBucketRow extends SqlRowBase {
  spent_cents: number;
}
interface ReservationRow extends SqlRowBase {
  entries_json: string;
}
interface UsesRow extends SqlRowBase {
  uses: number;
}
interface ResourceRow extends SqlRowBase {
  resource_id: string;
  rail: string;
  kind: string;
  root_id: string;
  chain_digest: string;
  handler_key: string | null;
  amount_cents: number | null;
  currency: string | null;
}

export function createSqlitePaymentStateStore(sql: Sql): PaymentStateStore {
  const rootCaps = new Map<string, number>();

  return {
    isRevoked: (rootId: string) => {
      const row = sql
        .exec<{ count: number } & SqlRowBase>(
          "SELECT COUNT(*) AS count FROM active_mandates WHERE root_digest = ? AND revoked_at IS NOT NULL",
          rootId,
        )
        .toArray()[0];
      return (row?.count ?? 0) > 0;
    },
    markRevoked: (rootId: string) => {
      const now = Math.floor(Date.now() / 1000);
      sql.exec(
        "UPDATE active_mandates SET revoked_at = COALESCE(revoked_at, ?) WHERE root_digest = ?",
        now,
        rootId,
      );
    },
    reserveSpend: (hops: ReadonlyArray<SpendHopBudget>, amountCents: number) =>
      sql.transaction((tx) => {
        const unique: Array<{ readonly hopId: string; readonly scopeKey: string; readonly capCents: number }> = [];
        const seen = new Set<string>();
        for (const hop of hops) {
          const k = `${hop.hopId}::${hop.scopeKey}`;
          if (seen.has(k)) continue;
          seen.add(k);
          const existing = tx
            .exec<SpendBucketRow>(
              "SELECT spent_cents FROM spend_buckets WHERE hop_id = ? AND scope_key = ?",
              hop.hopId,
              hop.scopeKey,
            )
            .toArray()[0];
          const current = existing?.spent_cents ?? 0;
          if (current + amountCents > hop.capCents) {
            return { ok: false, hopId: hop.hopId, capCents: hop.capCents, spentCents: current };
          }
          unique.push(hop);
        }

        const reservationId = `res_${crypto.randomUUID()}`;
        const entries = unique.map((h) => ({ hopId: h.hopId, scopeKey: h.scopeKey, amountCents }));
        for (const h of unique) {
          tx.exec(
            `INSERT INTO spend_buckets (hop_id, scope_key, spent_cents)
             VALUES (?, ?, ?)
             ON CONFLICT(hop_id, scope_key) DO UPDATE SET spent_cents = spend_buckets.spent_cents + excluded.spent_cents`,
            h.hopId,
            h.scopeKey,
            amountCents,
          );
          tx.exec(
            "UPDATE active_mandates SET spent_cents = spent_cents + ? WHERE chain_digest = ? OR root_digest = ?",
            amountCents,
            h.hopId,
            h.hopId,
          );
        }
        tx.exec(
          "INSERT INTO spend_reservations (reservation_id, entries_json, created_at) VALUES (?, ?, ?)",
          reservationId,
          JSON.stringify(entries),
          Math.floor(Date.now() / 1000),
        );
        return { ok: true, reservationId };
      }),
    releaseSpend: (reservationId: string) => {
      sql.transaction((tx) => {
        const row = tx
          .exec<ReservationRow>("SELECT entries_json FROM spend_reservations WHERE reservation_id = ?", reservationId)
          .toArray()[0];
        if (!row) return;
        tx.exec("DELETE FROM spend_reservations WHERE reservation_id = ?", reservationId);
        const entries = JSON.parse(row.entries_json) as Array<{ hopId: string; scopeKey: string; amountCents: number }>;
        for (const e of entries) {
          tx.exec(
            "UPDATE spend_buckets SET spent_cents = MAX(0, spent_cents - ?) WHERE hop_id = ? AND scope_key = ?",
            e.amountCents,
            e.hopId,
            e.scopeKey,
          );
          tx.exec(
            "UPDATE active_mandates SET spent_cents = MAX(0, spent_cents - ?) WHERE chain_digest = ? OR root_digest = ?",
            e.amountCents,
            e.hopId,
            e.hopId,
          );
        }
      });
    },
    incrementUse: (hopId: string, maxUses: number) => {
      const row = sql.exec<UsesRow>("SELECT uses FROM mandate_uses WHERE hop_id = ?", hopId).toArray()[0];
      const current = row?.uses ?? 0;
      if (current >= maxUses) return false;
      sql.exec(
        `INSERT INTO mandate_uses (hop_id, uses) VALUES (?, 1)
         ON CONFLICT(hop_id) DO UPDATE SET uses = mandate_uses.uses + 1`,
        hopId,
      );
      sql.exec(
        "UPDATE active_mandates SET uses_count = uses_count + 1 WHERE chain_digest = ? OR root_digest = ?",
        hopId,
        hopId,
      );
      return true;
    },
    incrementUses: (hops: ReadonlyArray<SpendHopUse>) =>
      sql.transaction((tx) => {
        const unique = new Map(hops.map((hop) => [hop.hopId, hop.maxUses]));
        for (const [hopId, maxUses] of unique) {
          const row = tx.exec<UsesRow>("SELECT uses FROM mandate_uses WHERE hop_id = ?", hopId).toArray()[0];
          if ((row?.uses ?? 0) >= maxUses) return false;
        }
        for (const hopId of unique.keys()) {
          tx.exec(
            `INSERT INTO mandate_uses (hop_id, uses) VALUES (?, 1)
             ON CONFLICT(hop_id) DO UPDATE SET uses = mandate_uses.uses + 1`,
            hopId,
          );
          tx.exec(
            "UPDATE active_mandates SET uses_count = uses_count + 1 WHERE chain_digest = ? OR root_digest = ?",
            hopId,
            hopId,
          );
        }
        return true;
      }),
    registerRootCap: (rootId: string, scopeKey: string, capCents: number) => {
      rootCaps.set(`${rootId}::${scopeKey}`, capCents);
    },
    getRootCap: (rootId: string, scopeKey: string) => rootCaps.get(`${rootId}::${scopeKey}`),
    getHopSpent: (hopId: string, scopeKey: string) => {
      const row = sql
        .exec<SpendBucketRow>(
          "SELECT spent_cents FROM spend_buckets WHERE hop_id = ? AND scope_key = ?",
          hopId,
          scopeKey,
        )
        .toArray()[0];
      return row?.spent_cents ?? 0;
    },
    registerResource: (resource: ActiveRailResource) => {
      sql.exec(
        `INSERT INTO rail_resources (resource_id, rail, kind, root_id, chain_digest, handler_key, amount_cents, currency, closed_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
         ON CONFLICT(resource_id) DO UPDATE SET
           rail = excluded.rail,
           kind = excluded.kind,
           root_id = excluded.root_id,
           chain_digest = excluded.chain_digest,
           handler_key = excluded.handler_key,
           amount_cents = excluded.amount_cents,
           currency = excluded.currency,
           closed_at = NULL`,
        resource.resourceId,
        resource.rail,
        resource.kind,
        resource.rootId,
        resource.chainDigest,
        resource.handlerKey ?? null,
        resource.amountCents ?? null,
        resource.currency ?? null,
        Math.floor(Date.now() / 1000),
      );
    },
    listActiveResources: (rootId: string) => {
      const rows = sql
        .exec<ResourceRow>(
          "SELECT resource_id, rail, kind, root_id, chain_digest, handler_key, amount_cents, currency FROM rail_resources WHERE root_id = ? AND closed_at IS NULL",
          rootId,
        )
        .toArray();
      return rows.map((r) => ({
        rail: r.rail as PaymentRailKind,
        kind: r.kind as ActiveRailResource["kind"],
        resourceId: r.resource_id,
        rootId: r.root_id,
        chainDigest: r.chain_digest,
        ...(r.handler_key ? { handlerKey: r.handler_key } : {}),
        ...(r.amount_cents !== null ? { amountCents: r.amount_cents } : {}),
        ...(r.currency ? { currency: r.currency as PaymentCurrency } : {}),
      }));
    },
    findResource: (resourceId: string) => {
      const r = sql
        .exec<ResourceRow>(
          "SELECT resource_id, rail, kind, root_id, chain_digest, handler_key, amount_cents, currency FROM rail_resources WHERE resource_id = ?",
          resourceId,
        )
        .toArray()[0];
      if (!r) return undefined;
      return {
        rail: r.rail as PaymentRailKind,
        kind: r.kind as ActiveRailResource["kind"],
        resourceId: r.resource_id,
        rootId: r.root_id,
        chainDigest: r.chain_digest,
        ...(r.handler_key ? { handlerKey: r.handler_key } : {}),
        ...(r.amount_cents !== null ? { amountCents: r.amount_cents } : {}),
        ...(r.currency ? { currency: r.currency as PaymentCurrency } : {}),
      };
    },
    markResourceClosed: (resourceId: string) => {
      sql.exec(
        "UPDATE rail_resources SET closed_at = COALESCE(closed_at, ?) WHERE resource_id = ?",
        Math.floor(Date.now() / 1000),
        resourceId,
      );
    },
  };
}

export function createSqlitePaymentGate(sql: Sql, cfg: RuntimeConfig): PaymentGate {
  return createPaymentMandateGate({
    registry: MANDATE_PAY_REGISTRY,
    refContains: briefRefContains,
    offline: cfg.pinnedToAccount
      ? {
          expectedRpId: cfg.rpId,
          ...(cfg.origin ? { expectedOrigin: cfg.origin } : {}),
        }
      : {},
    stateStore: createSqlitePaymentStateStore(sql),
    idempotencyStore: createSqliteIdempotencyStore(sql),
  });
}
