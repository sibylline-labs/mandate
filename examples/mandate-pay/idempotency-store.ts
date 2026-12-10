import type { SqlTransaction } from "apps";
import type {
  IdempotencyRecord,
  IdempotencyStore,
  PaymentCurrency,
  PaymentRailKind,
} from "@sibylline-labs/mandate-payments";
import type { SqlRowBase } from "./dto.js";

interface IdempotencyRow extends SqlRowBase {
  key: string;
  rail: string;
  operation: string;
  amount_cents: number;
  currency: string;
  root_id: string;
  chain_digest: string;
  status: string;
  resource_id: string | null;
  error_code: string | null;
  created_at: number;
  updated_at: number;
}

export function createSqliteIdempotencyStore(sql: SqlTransaction): IdempotencyStore {
  const mapRow = (r: IdempotencyRow): IdempotencyRecord => ({
    key: r.key,
    rail: r.rail as PaymentRailKind,
    operation: r.operation,
    amountCents: r.amount_cents,
    currency: r.currency as PaymentCurrency,
    rootId: r.root_id,
    chainDigest: r.chain_digest,
    status: r.status as IdempotencyRecord["status"],
    ...(r.resource_id ? { resourceId: r.resource_id } : {}),
    ...(r.error_code ? { errorCode: r.error_code } : {}),
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  });

  const get = (key: string): IdempotencyRecord | undefined => {
    const row = sql
      .exec<IdempotencyRow>("SELECT * FROM payment_idempotency WHERE key = ?", key)
      .toArray()[0];
    return row ? mapRow(row) : undefined;
  };

  return {
    claimPending: (input) => {
      const existing = get(input.key);
      if (existing !== undefined) return { ok: false, existing };
      const now = Math.floor(Date.now() / 1000);
      sql.exec(
        `INSERT INTO payment_idempotency (key, rail, operation, amount_cents, currency, root_id, chain_digest, status, resource_id, error_code, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, ?, ?)`,
        input.key,
        input.rail,
        input.operation,
        input.amountCents,
        input.currency,
        input.rootId,
        input.chainDigest,
        now,
        now,
      );
      return { ok: true };
    },
    markIssued: (key, resourceId) => {
      sql.exec(
        "UPDATE payment_idempotency SET status = 'issued', resource_id = ?, updated_at = ? WHERE key = ?",
        resourceId ?? null,
        Math.floor(Date.now() / 1000),
        key,
      );
    },
    markFailedPreIssuance: (key, errorCode) => {
      sql.exec(
        "UPDATE payment_idempotency SET status = 'failed', error_code = ?, updated_at = ? WHERE key = ?",
        errorCode,
        Math.floor(Date.now() / 1000),
        key,
      );
    },
    markUncertain: (key, errorCode) => {
      sql.exec(
        "UPDATE payment_idempotency SET status = 'uncertain', error_code = ?, updated_at = ? WHERE key = ?",
        errorCode,
        Math.floor(Date.now() / 1000),
        key,
      );
    },
    get,
  };
}
