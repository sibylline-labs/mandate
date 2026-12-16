/**
 * SQLite tables. The caps live in the schema itself: `CHECK` stops any node spending past
 * `max_uses`, and `UNIQUE` makes an idempotency key or a root `request_id` count once.
 */
export const SCHEMA = `
  CREATE TABLE IF NOT EXISTS nodes (
    id           TEXT PRIMARY KEY,
    parent_id    TEXT REFERENCES nodes(id),
    request_id   TEXT UNIQUE,
    handle_hash  TEXT NOT NULL UNIQUE,
    claims       TEXT NOT NULL,
    digest       TEXT NOT NULL,
    chain_digest TEXT NOT NULL,
    max_uses     INTEGER NOT NULL,
    uses_spent   INTEGER NOT NULL DEFAULT 0 CHECK (uses_spent BETWEEN 0 AND max_uses),
    holder       TEXT,
    revoked_at   INTEGER
  ) STRICT;
  CREATE INDEX IF NOT EXISTS nodes_by_parent ON nodes(parent_id);
  CREATE TABLE IF NOT EXISTS uses (
    use_id          TEXT PRIMARY KEY,
    mandate_id      TEXT NOT NULL REFERENCES nodes(id),
    idempotency_key TEXT,
    requested       TEXT NOT NULL,
    scope           TEXT NOT NULL,
    used_at         INTEGER NOT NULL,
    UNIQUE (mandate_id, idempotency_key)
  ) STRICT;
`;

/** The node and its ancestors, leaf first. */
export const LINE = `
  WITH RECURSIVE line(id, hop) AS (
    SELECT id, 0 FROM nodes WHERE id = ?
    UNION ALL
    SELECT n.parent_id, line.hop + 1 FROM nodes n JOIN line ON n.id = line.id WHERE n.parent_id IS NOT NULL
  )
  SELECT nodes.* FROM line JOIN nodes ON nodes.id = line.id ORDER BY line.hop
`;

/** End a node and every descendant, returning only the ones this call ended. */
export const REVOKE = `
  WITH RECURSIVE subtree(id) AS (
    SELECT id FROM nodes WHERE id = ?
    UNION ALL
    SELECT n.id FROM nodes n JOIN subtree ON n.parent_id = subtree.id
  )
  UPDATE nodes SET revoked_at = ? WHERE revoked_at IS NULL AND id IN (SELECT id FROM subtree) RETURNING id
`;

export interface NodeRow extends Record<string, SqlStorageValue> {
  id: string;
  parent_id: string | null;
  handle_hash: string;
  claims: string;
  digest: string;
  chain_digest: string;
  max_uses: number;
  uses_spent: number;
  holder: string | null;
  revoked_at: number | null;
}

export interface UseRow extends Record<string, SqlStorageValue> {
  use_id: string;
  mandate_id: string;
  requested: string;
  scope: string;
  used_at: number;
}
