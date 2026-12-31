/** The one Worker every campaign talks to. Bundled without `nodejs_compat`. */

import { DurableObject } from "cloudflare:workers";
import * as mandate from "../../../packages/core/dist/index.js";
import * as payments from "../../../packages/payments/dist/index.js";
import { runLedgerSeed } from "./ledger-sim.mjs";
import { evaluateAll } from "./verdicts.mjs";

/** Runs whole simulated schedules against its own SQLite storage, one fresh database per seed. */
export class Ledger extends DurableObject {
  run(seeds) {
    return seeds.map((seed) => {
      for (const table of ["spend_hold_hops", "spend_holds", "spend_buckets", "spend_revocations"]) {
        this.ctx.storage.sql.exec(`DROP TABLE IF EXISTS ${table}`);
      }
      const { digest, violations } = runLedgerSeed(mandate, seed, mandate.createSqlSpendStore(this.ctx.storage));
      return { seed, digest, violations };
    });
  }
}

/** One object per mandate root, as a deployment would have. */
export class Holds extends DurableObject {
  holds = payments.createLedgerSpendHoldStore({ store: mandate.createSqlSpendStore(this.ctx.storage) });
  reserve(request) {
    return this.holds.reserve(request);
  }
  capture(rootId, holdId, amount) {
    return this.holds.capture(rootId, holdId, amount);
  }
  release(rootId, holdId) {
    return this.holds.release(rootId, holdId);
  }
  revoke(rootId) {
    this.holds.revokeRoot(rootId);
    return true;
  }
  buckets() {
    try {
      return this.ctx.storage.sql.exec("SELECT mandate_id, scope, max, settled, held FROM spend_buckets ORDER BY mandate_id, scope").toArray();
    } catch {
      return [];
    }
  }
}

const holdsOf = (env, rootId) => env.HOLDS.get(env.HOLDS.idFromName(rootId));

/** Holds kept by another Worker process, reached over HTTP. */
const remoteHolds = (url) => ({
  reserve: async (hold) => {
    const res = await fetch(`${url}/reserve`, { method: "POST", body: JSON.stringify(hold) });
    if (!res.ok) throw new Error(`holds answered ${res.status}`);
    return res.json();
  },
});

/** Each isolate signs receipts with its own throwaway key. */
let receiptKey;

const routes = {
  "/verdicts": (_env, cases) => evaluateAll(mandate, payments, cases),
  "/ledger": (env, { shard, seeds }) => env.LEDGER.get(env.LEDGER.idFromName(String(shard))).run(seeds),
  "/verify": async (_env, { input, options }) => {
    const res = await payments.verifyCardAuthorization(input, { ...options, now: () => options.now });
    return { ok: res.ok, code: res.ok ? "ok" : res.code };
  },
  "/reserve": (env, request) => holdsOf(env, request.rootId).reserve(request),
  "/capture": (env, { rootId, holdId, amount }) => holdsOf(env, rootId).capture(rootId, holdId, amount),
  "/release": (env, { rootId, holdId }) => holdsOf(env, rootId).release(rootId, holdId),
  "/revoke": (env, { rootId }) => holdsOf(env, rootId).revoke(rootId),
  "/buckets": (env, { rootId }) => holdsOf(env, rootId).buckets(),
  "/authorize": async (env, { input, options, holdsUrl }) => {
    receiptKey ??= mandate.generateP256KeyPair();
    const authorizer = payments.createCardAuthorizer({
      ...options,
      now: () => options.now,
      holds: holdsUrl === undefined ? { reserve: (hold) => holdsOf(env, hold.rootId).reserve(hold) } : remoteHolds(holdsUrl),
      receiptKey: { kid: "fuzz", privateKey: (await receiptKey).privateKey },
    });
    const { code, hold } = await authorizer.authorize(input);
    return { code, hold };
  },
};

export default {
  async fetch(request, env) {
    if (request.method === "GET") return new Response("ready");
    const route = routes[new URL(request.url).pathname];
    if (route === undefined) return new Response("no such route", { status: 404 });
    let body;
    try {
      body = await request.json();
    } catch {
      return new Response("bad json", { status: 400 });
    }
    return Response.json(await route(env, body));
  },
};
