import { Database } from "bun:sqlite";
import type { AppSqlStorage, SqlValue } from "apps/contracts";

/** The SQLite storage an Executor app receives from its host, over an in-memory bun:sqlite database. */
export function createSqliteAppStorage(): { readonly db: Database; readonly storage: AppSqlStorage } {
  const db = new Database(":memory:");
  const storage: AppSqlStorage = {
    sql: {
      exec(sql: string, ...bindings: SqlValue[]) {
        const isRead = /^\s*(SELECT|PRAGMA|EXPLAIN|WITH)\b/i.test(sql) || /\bRETURNING\b/i.test(sql);
        if (isRead) {
          const stmt = db.query(sql);
          const rows = stmt.all(...(bindings as never[])) as Record<string, SqlValue>[];
          return { columnNames: stmt.columnNames, rowsRead: rows.length, rowsWritten: 0, toArray: () => rows };
        }
        if (bindings.length === 0) {
          db.exec(sql);
          return { columnNames: [], rowsRead: 0, rowsWritten: 0, toArray: () => [] };
        }
        const stmt = db.query(sql);
        const res = stmt.run(...(bindings as never[]));
        return { columnNames: [], rowsRead: 0, rowsWritten: Number(res.changes ?? 0), toArray: () => [] };
      },
    },
    transactionSync<T>(work: () => T): T {
      db.exec("BEGIN");
      try {
        const result = work();
        db.exec("COMMIT");
        return result;
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      }
    },
  };
  return { db, storage };
}
