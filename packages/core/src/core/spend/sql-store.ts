/**
 * SQLite `SpendLedgerStore` for a Cloudflare Durable Object: `createSqlSpendStore(ctx.storage)`.
 *
 * The cap is a CHECK on the row, so a write that would break it fails and rolls back even if the
 * ledger above it were wrong. Use one object per mandate root (or per tenant): a line whose hops
 * live in different objects cannot be charged atomically.
 */

import type { SpendBucket, SpendBudget, SpendHold, SpendHoldStatus, SpendLedgerStore } from "./types.js";

type SqlRow = Record<string, unknown>;

/** The part of a Durable Object's `ctx.storage` this store uses. */
export interface SqlSpendStorage {
  readonly sql: {
    exec(query: string, ...bindings: Array<string | number | null>): { toArray(): Array<SqlRow> };
  };
  transactionSync<T>(fn: () => T): T;
}

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS spend_buckets (
    mandate_id TEXT NOT NULL,
    scope      TEXT NOT NULL,
    max        INTEGER NOT NULL,
    settled    INTEGER NOT NULL CHECK (settled >= 0),
    held       INTEGER NOT NULL CHECK (held >= 0),
    PRIMARY KEY (mandate_id, scope),
    CHECK (settled + held <= max)
  ) STRICT;
  CREATE TABLE IF NOT EXISTS spend_holds (
    hold_id         TEXT PRIMARY KEY,
    mandate_id      TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    scope           TEXT NOT NULL,
    amount          INTEGER NOT NULL CHECK (amount > 0),
    captured_amount INTEGER NOT NULL CHECK (captured_amount BETWEEN 0 AND amount),
    status          TEXT NOT NULL CHECK (status IN ('active', 'captured', 'released', 'expired', 'revoked')),
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    ended_at        INTEGER,
    budgets         TEXT NOT NULL,
    UNIQUE (mandate_id, idempotency_key)
  ) STRICT;
  CREATE INDEX IF NOT EXISTS spend_holds_due ON spend_holds (expires_at) WHERE status = 'active';
  CREATE TABLE IF NOT EXISTS spend_hold_hops (
    mandate_id TEXT NOT NULL,
    hold_id    TEXT NOT NULL REFERENCES spend_holds (hold_id),
    PRIMARY KEY (mandate_id, hold_id)
  ) STRICT;
  CREATE TABLE IF NOT EXISTS spend_revocations (
    mandate_id TEXT PRIMARY KEY,
    revoked_at INTEGER NOT NULL
  ) STRICT;
`;

const bucketOf = (row: SqlRow): SpendBucket => ({
  mandate_id: row.mandate_id as string,
  scope: row.scope as string,
  max: row.max as number,
  settled: row.settled as number,
  held: row.held as number,
});

const holdOf = (row: SqlRow): SpendHold => ({
  hold_id: row.hold_id as string,
  mandate_id: row.mandate_id as string,
  idempotency_key: row.idempotency_key as string,
  scope: row.scope as string,
  amount: row.amount as number,
  captured_amount: row.captured_amount as number,
  status: row.status as SpendHoldStatus,
  created_at: row.created_at as number,
  expires_at: row.expires_at as number,
  ended_at: row.ended_at as number | null,
  budgets: JSON.parse(row.budgets as string) as ReadonlyArray<SpendBudget>,
});

/** Create a durable store. The tables are created on first use, never on construction. */
export function createSqlSpendStore(storage: SqlSpendStorage): SpendLedgerStore {
  // Not remembered across operations: a caller's own transaction may roll the tables back.
  let inTransaction = false;
  const prepare = (): void => {
    if (!inTransaction) storage.sql.exec(SCHEMA);
  };
  const rows = (query: string, ...bindings: Array<string | number | null>): Array<SqlRow> => {
    prepare();
    return storage.sql.exec(query, ...bindings).toArray();
  };
  const firstHold = (found: Array<SqlRow>): SpendHold | undefined => (found[0] === undefined ? undefined : holdOf(found[0]));

  return {
    transaction: (fn) => {
      prepare();
      const nested = inTransaction;
      inTransaction = true;
      try {
        return storage.transactionSync(fn);
      } finally {
        inTransaction = nested;
      }
    },
    getBucket: (mandateId, scope) => {
      const row = rows("SELECT * FROM spend_buckets WHERE mandate_id = ? AND scope = ?", mandateId, scope)[0];
      return row === undefined ? undefined : bucketOf(row);
    },
    putBucket: (b) => {
      rows(
        `INSERT INTO spend_buckets (mandate_id, scope, max, settled, held) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT (mandate_id, scope) DO UPDATE SET settled = excluded.settled, held = excluded.held`,
        b.mandate_id, b.scope, b.max, b.settled, b.held,
      );
    },
    getHold: (holdId) => firstHold(rows("SELECT * FROM spend_holds WHERE hold_id = ?", holdId)),
    findHold: (mandateId, key) =>
      firstHold(rows("SELECT * FROM spend_holds WHERE mandate_id = ? AND idempotency_key = ?", mandateId, key)),
    putHold: (h) => {
      rows(
        `INSERT INTO spend_holds
           (hold_id, mandate_id, idempotency_key, scope, amount, captured_amount, status, created_at, expires_at, ended_at, budgets)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (hold_id) DO UPDATE SET
           captured_amount = excluded.captured_amount, status = excluded.status, ended_at = excluded.ended_at`,
        h.hold_id, h.mandate_id, h.idempotency_key, h.scope, h.amount, h.captured_amount, h.status,
        h.created_at, h.expires_at, h.ended_at, JSON.stringify(h.budgets),
      );
      for (const { mandate_id } of h.budgets) {
        rows("INSERT OR IGNORE INTO spend_hold_hops (mandate_id, hold_id) VALUES (?, ?)", mandate_id, h.hold_id);
      }
    },
    listDue: (at, limit) =>
      rows("SELECT * FROM spend_holds WHERE status = 'active' AND expires_at <= ? ORDER BY expires_at LIMIT ?", at, limit).map(holdOf),
    listActiveOn: (mandateId) =>
      rows(
        `SELECT h.* FROM spend_hold_hops p JOIN spend_holds h ON h.hold_id = p.hold_id
         WHERE p.mandate_id = ? AND h.status = 'active'`,
        mandateId,
      ).map(holdOf),
    nextExpiry: () => (rows("SELECT MIN(expires_at) AS at FROM spend_holds WHERE status = 'active'")[0]?.at ?? null) as number | null,
    isRevoked: (mandateId) => rows("SELECT 1 FROM spend_revocations WHERE mandate_id = ?", mandateId).length > 0,
    markRevoked: (mandateId, at) => {
      rows("INSERT OR IGNORE INTO spend_revocations (mandate_id, revoked_at) VALUES (?, ?)", mandateId, at);
    },
  };
}
