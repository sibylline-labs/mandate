import { Database } from "bun:sqlite";
import type { SqlSpendStorage } from "../../packages/core/src/index.js";

/** `ctx.storage` of a SQLite Durable Object, over bun:sqlite. */
export function sqliteStorage(): SqlSpendStorage {
  const db = new Database(":memory:");
  return {
    sql: {
      exec: (query, ...bindings) => {
        if (bindings.length === 0 && query.includes("CREATE TABLE")) {
          db.exec(query);
          return { toArray: () => [] };
        }
        const rows = db.query(query).all(...bindings) as Array<Record<string, unknown>>;
        return { toArray: () => rows };
      },
    },
    transactionSync: (fn) => db.transaction(fn)(),
  };
}
