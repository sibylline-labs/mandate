import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { createAppHandler, hostContext } from "apps/host";
import type { AppSqlStorage, SqlValue } from "apps/contracts";
import type { MandateRootRequest } from "@sibylline-labs/mandate";
import { createMemoryAuthority, createSoftAuthenticator, type SoftAuthenticator } from "@sibylline-labs/mandate/testing";
import { createMandateDemoApp } from "../examples/executor-app/index.js";
import { DEMO_MANDATE_REGISTRY } from "../examples/executor-app/scopes.js";

const REPO_ROOT = resolve(import.meta.dir, "..");
const MIGRATION_SQL = readFileSync(
  join(REPO_ROOT, "examples/executor-app/migrations/0001_mandate_audit.sql"),
  "utf8",
);
const APP_FILES = [{ path: "migrations/0001_mandate_audit.sql", content: MIGRATION_SQL }];

function createSqliteAppStorage(): { readonly db: Database; readonly storage: AppSqlStorage } {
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

interface HostEnvelope<T = unknown> {
  readonly ok: boolean;
  readonly value?: T;
  readonly error?: { readonly _tag?: string; readonly message?: string };
}

async function invokeApp<T = unknown>(
  handler: ReturnType<typeof createAppHandler>,
  storage: AppSqlStorage,
  body: Record<string, unknown>,
  linkedAccounts: readonly Record<string, unknown>[] = [],
): Promise<{ readonly status: number; readonly body: HostEnvelope<T> }> {
  const ctx = {
    ...hostContext({ app: { mandateAuthority: linkedAccounts as never }, user: {} }),
    storage,
    files: APP_FILES,
  };
  const res = await handler(
    new Request("http://executor.local/", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }),
    ctx,
  );
  return { status: res.status, body: (await res.json()) as HostEnvelope<T> };
}

describe("examples/executor-app cold-isolate durable config", () => {
  const rpId = "rp.mandate-cold.example.com";
  const origin = `https://${rpId}`;
  let authenticator: SoftAuthenticator;
  let localhostAuthenticator: SoftAuthenticator;
  let authorityServer: ReturnType<typeof Bun.serve>;
  let authorityUrl = "";
  const seenAuthorityRequests: Array<{ readonly scope: string; readonly signUrl: string }> = [];

  beforeAll(async () => {
    authenticator = await createSoftAuthenticator({ rpId, origin });
    localhostAuthenticator = await createSoftAuthenticator({ rpId: "localhost", origin: "https://localhost" });
    const authority = createMemoryAuthority({
      registry: DEMO_MANDATE_REGISTRY,
      now: () => Math.floor(Date.now() / 1000),
      issuer: "https://authority.mandate-cold.example.com",
      signUrlBase: "https://authority.mandate-cold.example.com/sign",
      rpId,
      origin,
    });
    authority.registerPasskey(authenticator.credentialId, authenticator.publicKeyJwk);

    authorityServer = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: async (req) => {
        const url = new URL(req.url);
        if (req.method === "GET" && url.pathname === "/.well-known/jwks.json") {
          return Response.json(await authority.jwks());
        }
        if (req.method === "POST" && url.pathname === "/v1/mandates/requests") {
          const body = (await req.json()) as Parameters<typeof authority.createRequest>[0];
          const created = await authority.createRequest(body);
          seenAuthorityRequests.push({ scope: body.terms.scopes[0] ?? "", signUrl: created.sign_url });
          return Response.json(created, { status: 201 });
        }
        return new Response("Not Found", { status: 404 });
      },
    });
    authorityUrl = `http://127.0.0.1:${authorityServer.port}`;
  });

  afterAll(() => {
    authorityServer.stop(true);
  });

  async function signRefundProof(auth: SoftAuthenticator, amountCents: number, reqSuffix: string): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    const request: MandateRootRequest = {
      request_id: `01J0000000000000000000${reqSuffix}`,
      principal: { _tag: "member", member_id: "mem_01J000000000000000000001" },
      iat: now - 30,
      exp: now + 3600,
      max_depth: 1,
      max_uses: 3,
      scopes: [`mandate:refund:issue?amount_cents=${amountCents}&currencies=USD`],
    };
    return JSON.stringify(await auth.signRootProof(request));
  }

  // admits: integration: proves fresh app instances backed by the same migrated SQLite DB hydrate persisted mandate_config for getConfig, verify, requestAuthority, and partial configure across cold isolates instead of snapping back to localhost.
  test("SQLite mandate_config hydrates across cold isolates for getConfig, verify, requestAuthority, and partial configure", async () => {
    const { db, storage } = createSqliteAppStorage();
    try {
      // Isolate 1: migrate SQLite and persist non-default config via mandate.configure
      const isolate1 = createAppHandler(createMandateDemoApp());
      const migrated = await invokeApp(isolate1, storage, { operation: "migrate" });
      expect(migrated.status).toBe(200);
      expect(migrated.body.ok).toBe(true);

      const configured = await invokeApp<{ expectedRpId: string; authorityUrl?: string; updatedAt: number }>(
        isolate1,
        storage,
        {
          operation: "call",
          tool: "mandate.configure",
          input: {
            expectedRpId: rpId,
            expectedOrigin: origin,
            authorityUrl,
            allowInsecureHttp: true,
            defaultSession: "executor:cold-sqlite",
          },
        },
      );
      expect(configured.status).toBe(200);
      expect(configured.body.ok).toBe(true);
      expect(configured.body.value?.expectedRpId).toBe(rpId);
      expect(configured.body.value?.authorityUrl).toBe(authorityUrl);
      const persistedUpdatedAt = configured.body.value?.updatedAt ?? 0;
      expect(persistedUpdatedAt).toBeGreaterThan(0);

      // Isolate 2: completely fresh createMandateDemoApp() instance over the SAME SQLite DB (zero linked accounts)
      const isolate2 = createAppHandler(createMandateDemoApp());
      const readConfig = await invokeApp<{
        expectedRpId: string;
        expectedOrigin?: string;
        authorityUrl?: string;
        allowInsecureHttp: boolean;
        defaultSession: string;
        updatedAt: number;
      }>(isolate2, storage, { operation: "call", tool: "mandate.getConfig", input: {} });
      expect(readConfig.status).toBe(200);
      expect(readConfig.body.value).toEqual({
        expectedRpId: rpId,
        expectedOrigin: origin,
        authorityUrl,
        allowInsecureHttp: true,
        defaultSession: "executor:cold-sqlite",
        updatedAt: persistedUpdatedAt,
      });

      // Isolate 3: fresh instance calls mandate.verify directly without calling getConfig first
      const isolate3 = createAppHandler(createMandateDemoApp());
      const proofJson = await signRefundProof(authenticator, 5000, "0201");
      const verified = await invokeApp<{ ok: boolean; code?: string; coveredBy?: string }>(isolate3, storage, {
        operation: "call",
        tool: "mandate.verify",
        input: { proofJson, requiredScope: "mandate:refund:issue?amount_cents=2500&currencies=USD" },
      });
      expect(verified.status).toBe(200);
      expect(verified.body.value?.ok).toBe(true);
      expect(verified.body.value?.coveredBy).toBe("mandate:refund:issue?amount_cents=5000&currencies=USD");

      // Isolate 4: fresh instance calls mandate.requestAuthority directly and reaches persisted authorityUrl
      const isolate4 = createAppHandler(createMandateDemoApp());
      const reqBefore = seenAuthorityRequests.length;
      const prompt = await invokeApp<{ signUrl?: string; requestId?: string; scope: string }>(isolate4, storage, {
        operation: "call",
        tool: "mandate.requestAuthority",
        input: { scope: "mandate:refund:issue?amount_cents=8000&currencies=USD", maxUses: 1, maxDepth: 1 },
      });
      expect(prompt.status).toBe(200);
      expect(prompt.body.ok).toBe(true);
      expect(prompt.body.value?.signUrl).toStartWith("https://authority.mandate-cold.example.com/sign/");
      expect(prompt.body.value?.requestId).toBeDefined();
      expect(seenAuthorityRequests.length).toBe(reqBefore + 1);

      // Isolate 5: partial mandate.configure on a cold isolate preserves previously persisted expectedRpId & authorityUrl
      const isolate5 = createAppHandler(createMandateDemoApp());
      const patched = await invokeApp<{ expectedRpId: string; authorityUrl?: string; signUrlTemplate?: string }>(
        isolate5,
        storage,
        {
          operation: "call",
          tool: "mandate.configure",
          input: { signUrlTemplate: "https://fallback.example.com/sign?scope={scope}" },
        },
      );
      expect(patched.status).toBe(200);
      expect(patched.body.value?.expectedRpId).toBe(rpId);
      expect(patched.body.value?.authorityUrl).toBe(authorityUrl);
      expect(patched.body.value?.signUrlTemplate).toBe("https://fallback.example.com/sign?scope={scope}");
    } finally {
      db.close();
    }
  });

  // admits: integration: proves async defineApp factory hydrates withMandateApprovals from linked mandateAuthority app account on cold isolates (no ctx.sql in ApprovalContext), falls back on empty SQLite, and keeps zero-account installs operational.
  test("linked mandateAuthority app account configures withMandateApprovals on cold isolates while preserving zero-account defaults", async () => {
    const { db, storage } = createSqliteAppStorage();
    try {
      const bootstrap = createAppHandler(createMandateDemoApp());
      const migrated = await invokeApp(bootstrap, storage, { operation: "migrate" });
      expect(migrated.status).toBe(200);

      // Verify declared requirements expose optional `.many()` app account with `plain()` fields
      const reqs = await invokeApp<{
        accounts: {
          app: {
            mandateAuthority: {
              cardinality: string;
              definition: Record<string, unknown> & {
                auth: { config: { plain?: string[] } };
              };
            };
          };
        };
      }>(bootstrap, storage, { operation: "requirements" });
      expect(reqs.status).toBe(200);
      const slot = reqs.body.value?.accounts.app.mandateAuthority;
      expect(slot?.cardinality).toBe("many");
      expect(slot?.definition.auth.config.plain).toEqual([
        "authorityUrl",
        "expectedOrigin",
        "expectedRpId",
        "signUrlTemplate",
      ]);

      // Zero-account default: unlinked cold isolate starts cleanly and defaults to localhost
      const unlinkedIsolate = createAppHandler(createMandateDemoApp());
      const unlinkedCfg = await invokeApp<{ expectedRpId: string; updatedAt: number }>(
        unlinkedIsolate,
        storage,
        { operation: "call", tool: "mandate.getConfig", input: {} },
        [],
      );
      expect(unlinkedCfg.status).toBe(200);
      expect(unlinkedCfg.body.value?.expectedRpId).toBe("localhost");
      expect(unlinkedCfg.body.value?.updatedAt).toBe(0);

      const linkedAccount = {
        id: "acc_01J00000000000000000000099",
        provider: slot!.definition,
        method: "config",
        fields: {
          expectedRpId: rpId,
          expectedOrigin: origin,
          authorityUrl,
          signUrlTemplate: "https://signer.example.com/sign?scope={scope}",
        },
      };

      // Cold isolate with linked app account and EMPTY SQLite mandate_config table:
      // 1. withMandateApprovals approves Tier 1 proof for linked expectedRpId with zero prior mandate.* calls
      const coldApprovalIsolate = createAppHandler(createMandateDemoApp({ allowInsecureHttp: true }));
      const validProof = await signRefundProof(authenticator, 5000, "0202");
      const approved = await invokeApp<{ orderId: string; amountCents: number }>(
        coldApprovalIsolate,
        storage,
        {
          operation: "call",
          tool: "refunds.issue",
          input: { orderId: "ord_cold_acc_1", amountCents: 2000, currency: "USD", _mandate: validProof },
        },
        [linkedAccount],
      );
      expect(approved.status).toBe(200);
      expect(approved.body.ok).toBe(true);
      expect(approved.body.value?.orderId).toBe("ord_cold_acc_1");

      // 2. Cold isolate rejects a proof signed for "localhost" (proves it is NOT falling back to localhost)
      const localhostProof = await signRefundProof(localhostAuthenticator, 5000, "0203");
      const wrongRpIsolate = createAppHandler(createMandateDemoApp({ allowInsecureHttp: true }));
      const blockedWrongRp = await invokeApp(
        wrongRpIsolate,
        storage,
        {
          operation: "call",
          tool: "refunds.issue",
          input: { orderId: "ord_wrong_rp", amountCents: 1000, currency: "USD", _mandate: localhostProof },
        },
        [linkedAccount],
      );
      expect(blockedWrongRp.status).toBe(403);
      expect(blockedWrongRp.body.ok).toBe(false);
      expect(blockedWrongRp.body.error?._tag).toBe("HostToolBlocked");

      // 3. Cold isolate out-of-bounds call uses linked authorityUrl to mint a real sign_url
      const oobIsolate = createAppHandler(createMandateDemoApp({ allowInsecureHttp: true }));
      const reqBefore = seenAuthorityRequests.length;
      const blockedOob = await invokeApp(
        oobIsolate,
        storage,
        {
          operation: "call",
          tool: "refunds.issue",
          input: { orderId: "ord_oob", amountCents: 9900, currency: "USD", _mandate: validProof },
        },
        [linkedAccount],
      );
      expect(blockedOob.status).toBe(403);
      expect(seenAuthorityRequests.length).toBe(reqBefore + 1);
      expect(seenAuthorityRequests.at(-1)?.signUrl).toStartWith("https://authority.mandate-cold.example.com/sign/");

      // 4. mandate.getConfig on a cold isolate with empty SQLite falls back to the linked app account
      const readFallbackIsolate = createAppHandler(createMandateDemoApp());
      const fallbackCfg = await invokeApp<{
        expectedRpId: string;
        expectedOrigin?: string;
        authorityUrl?: string;
        signUrlTemplate?: string;
      }>(readFallbackIsolate, storage, { operation: "call", tool: "mandate.getConfig", input: {} }, [linkedAccount]);
      expect(fallbackCfg.status).toBe(200);
      expect(fallbackCfg.body.value?.expectedRpId).toBe(rpId);
      expect(fallbackCfg.body.value?.expectedOrigin).toBe(origin);
      expect(fallbackCfg.body.value?.authorityUrl).toBe(authorityUrl);
      expect(fallbackCfg.body.value?.signUrlTemplate).toBe("https://signer.example.com/sign?scope={scope}");
    } finally {
      db.close();
    }
  });
});
