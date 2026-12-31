/**
 * Execute 100% of `vectors/*.json` against compiled `packages/core/dist/index.js`
 * PLUS `@sibylline-labs/mandate-executor/core` and `@sibylline-labs/mandate-mcp`
 * middleware checks inside Cloudflare `workerd` with ZERO `nodejs_compat` flags. Spend holds
 * race revocation, and the card authorizer runs its vectors, a purchase race, overlapping scopes
 * and holds that land after the deadline, over a SQLite Durable Object.
 */

import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const WORK_DIR = join(process.cwd(), "data/workerd-test");
rmSync(WORK_DIR, { recursive: true, force: true });
mkdirSync(join(WORK_DIR, "do"), { recursive: true });

const offline = readFileSync("vectors/offline-v1.json", "utf8");
const narrows = readFileSync("vectors/narrows-v1.json", "utf8");
const stamp = readFileSync("vectors/stamp-v1.json", "utf8");
const legacy = readFileSync("vectors/legacy-attestation-v1.json", "utf8");
const httpPop = readFileSync("vectors/http-pop.json", "utf8");
const cardJit = readFileSync("vectors/card-jit-v1.json", "utf8");

const entrySource = `
import { DurableObject } from "cloudflare:workers";
import * as mandate from "../../packages/core/dist/index.js";
import * as mandateExec from "../../packages/executor/dist/core.js";
import * as mandateMcp from "../../packages/mcp/dist/index.js";
import * as mandatePayments from "../../packages/payments/dist/index.js";
import { runCardVectors } from "../../tests/runtimes/card-vector-runner.mjs";
import { runGoldenVectors } from "../../tests/runtimes/vector-runner.mjs";

const suites = {
  offline: ${offline},
  narrows: ${narrows},
  stamp: ${stamp},
  legacy: ${legacy},
  httpPop: ${httpPop},
};

const spendScope = (max) => "mandate:payments:spend?currency=USD&max=" + max;
const pause = () => new Promise((resolve) => setTimeout(resolve, 1));

export class SpendObject extends DurableObject {
  ledger = mandate.createSpendLedger({ store: mandate.createSqlSpendStore(this.ctx.storage) });

  async buy(key, amount) {
    const line = [{ id: "root", exp: Math.floor(Date.now() / 1000) + 600, scopes: [spendScope(500)] }];
    const plan = mandate.planSpend(line, spendScope(amount), { registry: mandatePayments.PAYMENT_MANDATE_REGISTRY });
    await pause();
    return this.ledger.reserve({ plan, idempotency_key: key });
  }
  // One hop signs 300 for groceries inside 500 for anything.
  buyOverlapping(amount, mcc) {
    const scopes = [spendScope(300) + "&mcc=5411", spendScope(500)];
    const line = [{ id: "root", exp: Math.floor(Date.now() / 1000) + 600, scopes }];
    const plan = mandate.planSpend(line, spendScope(amount) + "&mcc=" + mcc, { registry: mandatePayments.PAYMENT_MANDATE_REGISTRY });
    const res = this.ledger.reserve({ plan, idempotency_key: "overlap-" + amount + "-" + mcc });
    return res._tag === "refused" ? res.code : res._tag;
  }
  async capture(hold_id) {
    await pause();
    return this.ledger.capture({ hold_id });
  }
  revoke() {
    return this.ledger.revoke(["root"]).length;
  }
  balance() {
    return this.ledger.balance("root", spendScope(500));
  }
}

const cardSuite = ${cardJit};

export class CardHolds extends DurableObject {
  holds = mandatePayments.createLedgerSpendHoldStore({
    store: mandate.createSqlSpendStore(this.ctx.storage),
    now: () => cardSuite.options.now,
  });

  reserve(request) {
    return this.holds.reserve(request);
  }
  async reserveLate(request) {
    await new Promise((resolve) => setTimeout(resolve, 30));
    return this.holds.reserve(request);
  }
  abort(rootId, holdId) {
    return this.holds.abort(rootId, holdId);
  }
  revokeRoot(rootId) {
    this.holds.revokeRoot(rootId);
  }
}

const cardHolds = (env, name) => env.CARD_HOLDS.get(env.CARD_HOLDS.idFromName(name));

// The vectors' mandate allows 5000 in total, so 3 of these 8 purchases fit.
async function raceCardPurchases(env) {
  const { now, expectedRpId, expectedOrigin } = cardSuite.options;
  const { proof, request } = cardSuite.cases.find((c) => c.id === "approve_root");
  const { privateKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const authorizer = mandatePayments.createCardAuthorizer({
    expectedRpId,
    expectedOrigin,
    now: () => now,
    holds: { reserve: (hold) => cardHolds(env, hold.rootId).reserve(hold) },
    receiptKey: { kid: "race", privateKey },
  });
  const raced = await Promise.all(
    Array.from({ length: 8 }, (_, i) =>
      authorizer.authorize({
        request: { ...request, authorizationId: "race-" + i, amountCents: 1500 },
        proof,
        enrolledPasskeys: cardSuite.enrolledPasskeys,
      }),
    ),
  );
  const codes = raced.map((r) => r.code).sort().join();
  const want = [...Array(3).fill("approved"), ...Array(5).fill("cap_exceeded")].join();
  if (codes !== want) throw new Error("card purchases in a Durable Object: " + codes);
}

// Six holds land after their declines. Each is the mandate's whole cap, so one left behind shows.
async function withdrawLateHolds(env) {
  const { now, expectedRpId, expectedOrigin } = cardSuite.options;
  const { proof, request } = cardSuite.cases.find((c) => c.id === "approve_root");
  const { privateKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const stub = cardHolds(env, "late");
  const background = [];
  const card = (method, extra) =>
    mandatePayments.createCardAuthorizer({
      expectedRpId,
      expectedOrigin,
      now: () => now,
      holds: { reserve: (hold) => stub[method](hold), abort: (rootId, holdId) => stub.abort(rootId, holdId) },
      receiptKey: { kid: "late", privateKey },
      ...extra,
    });
  const slow = card("reserveLate", { holdTimeoutMs: 2, waitUntil: (work) => background.push(work) });
  const buy = (authorizer, id) =>
    authorizer.authorize({
      request: { ...request, authorizationId: id, amountCents: 5000 },
      proof,
      enrolledPasskeys: cardSuite.enrolledPasskeys,
    });
  const codes = [];
  for (let i = 0; i < 6; i += 1) {
    codes.push((await buy(slow, "late-" + i)).responseCode);
    await Promise.all(background);
  }
  codes.push((await buy(card("reserve"), "after")).responseCode);
  if (codes.join() !== "91,91,91,91,91,91,00") throw new Error("late holds in a Durable Object: " + codes);
}

async function chargeOverlappingScopes(env) {
  const stub = env.SPEND.get(env.SPEND.idFromName("overlap"));
  const seen = [];
  for (const [amount, mcc] of [[300, "5411"], [1, "5411"], [201, "5999"], [200, "5999"]]) seen.push(await stub.buyOverlapping(amount, mcc));
  const want = "held,cap_exceeded,cap_exceeded,held";
  if (seen.join() !== want) throw new Error("overlapping scopes in a Durable Object: " + seen);
}

async function raceSpendHolds(env) {
  const stub = env.SPEND.get(env.SPEND.idFromName("race"));
  const raced = await Promise.all(Array.from({ length: 10 }, (_, i) => stub.buy("buy-" + (i % 8), 100)));
  const ids = [...new Set(raced.flatMap((r) => (r._tag === "held" ? [r.hold.hold_id] : [])))];
  const first = await stub.capture(ids[0]);
  const [ended, late] = [await stub.revoke(), await stub.capture(ids[1])];
  const { settled, held } = await stub.balance();
  const seen = { holds: ids.length, first: first._tag, ended, late: late.code, settled, held };
  const want = { holds: 5, first: "captured", ended: 4, late: "revoked", settled: 100, held: 0 };
  if (JSON.stringify(seen) !== JSON.stringify(want)) throw new Error("spend holds in a Durable Object: " + JSON.stringify(seen));
}

export default {
  async test(_controller, env) {
    await raceSpendHolds(env);
    await raceCardPurchases(env);
    await withdrawLateHolds(env);
    await chargeOverlappingScopes(env);
    const summary = await runGoldenVectors(mandate, suites);
    if (summary.failures.length > 0 || summary.total !== 80) {
      throw new Error("workerd vector failures: " + JSON.stringify(summary.failures));
    }

    const cards = await runCardVectors(mandatePayments, cardSuite, (id) => cardHolds(env, "vector-" + id));
    if (cards.failures.length > 0 || cards.total !== 23) {
      throw new Error("workerd card vector failures: " + JSON.stringify(cards.failures));
    }

    const validCase = suites.offline.cases.find((c) => c.expect?.ok === true && c.options?.requiredScope);
    if (!validCase) throw new Error("missing positive offline golden vector");

    // Verify @sibylline-labs/mandate-executor/core inside workerd (zero nodejs_compat)
    const verifier = mandateExec.createMandateVerifier({
      now: () => validCase.options.now,
      offline: { expectedRpId: validCase.options.expectedRpId, expectedOrigin: validCase.options.expectedOrigin, enrolledRootKeys: validCase.options.enrolledRootKeys },
      signUrl: ({ scope }) => "https://signer.example.com/sign?scope=" + encodeURIComponent(scope),
    });
    const approval = mandateExec.createMandateApproval(
      ({ toolName }) => (toolName === "guarded.op" ? validCase.options.requiredScope : null),
      verifier,
    );
    const signal = new AbortController().signal;
    if ((await approval({ toolName: "guarded.op", toolInput: { _mandate: validCase.proof }, signal })) !== "approved") {
      throw new Error("executor/core workerd approval expected approved");
    }
    if ((await approval({ toolName: "guarded.op", toolInput: {}, signal })) !== "denied") {
      throw new Error("executor/core workerd missing mandate expected denied");
    }

    // Verify @sibylline-labs/mandate-mcp inside workerd (zero nodejs_compat)
    const mcp = mandateMcp.createMcpMandateMiddleware({
      scopeMapper: (name) => (name === "guarded_tool" ? validCase.options.requiredScope : null),
      now: () => validCase.options.now,
      offline: { expectedRpId: validCase.options.expectedRpId, expectedOrigin: validCase.options.expectedOrigin, enrolledRootKeys: validCase.options.enrolledRootKeys },
      signUrl: ({ scope }) => "https://signer.example.com/sign?scope=" + encodeURIComponent(scope),
    });
    let strippedHeader = "not-called";
    const handler = mcp.wrapFetchHandler(async (req) => {
      strippedHeader = String(req.headers.get("x-mandate"));
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { ok: true } }), {
        headers: { "content-type": "application/json" },
      });
    });
    const okRes = await handler(
      new Request("https://worker.example.com/mcp", {
        method: "POST",
        headers: { "content-type": "application/json", "x-mandate": JSON.stringify(validCase.proof) },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "guarded_tool", arguments: {} } }),
      }),
    );
    const okJson = await okRes.json();
    if (!okJson.result?.ok || strippedHeader !== "null") {
      throw new Error("mcp workerd fetch handler failed: " + JSON.stringify({ okJson, strippedHeader }));
    }
    const deniedRes = await handler(
      new Request("https://worker.example.com/mcp", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "guarded_tool", arguments: {} } }),
      }),
    );
    const deniedJson = await deniedRes.json();
    if (deniedJson.result?.structuredContent?.code !== "missing_mandate" || !deniedJson.result?.structuredContent?.sign_url) {
      throw new Error("mcp workerd denial failed: " + JSON.stringify(deniedJson));
    }

    // Verify @sibylline-labs/mandate-payments inside workerd (zero nodejs_compat): RS256 JWKS + AgentCard v2 OAuth + cascade revoke
    const rsa = await mandatePayments.generateRs256KeyPair();
    const rs256 = mandatePayments.createRs256JwtAuthProvider({
      issuer: "https://auth.worker.example",
      kid: "workerd-rs256-1",
      privateKey: rsa.privateKey,
      publicKey: rsa.publicKey,
      subject: "buyer-worker-1",
    });
    const userJwt = await rs256.getUserJwt();
    const verifiedJwt = await rs256.verifyUserJwt(userJwt, "buyer-worker-1");
    if (!verifiedJwt || verifiedJwt.sub !== "buyer-worker-1") {
      throw new Error("payments workerd RS256 JWKS verification failed");
    }
    const payGate = mandatePayments.createPaymentMandateGate();
    let closedCardId = "";
    let oauthCalls = 0;
    const agentCard = mandatePayments.createAgentCardPaymentAdapter({
      gate: payGate,
      clientId: "ac_client_w1",
      clientSecret: "acs_secret_w1",
      fetch: async (url, init) => {
        const u = new URL(typeof url === "string" ? url : url.url);
        const m = init?.method ?? "GET";
        if (m === "POST" && u.pathname === "/api/v2/oauth/token") {
          oauthCalls += 1;
          return new Response(JSON.stringify({ access_token: "ac_w_tok", token_type: "Bearer", expires_in: 3600, scope: "api" }), { status: 200 });
        }
        if (m === "POST" && u.pathname.endsWith("/close")) {
          const parts = u.pathname.split("/");
          closedCardId = parts[parts.length - 2] ?? "";
          return new Response(JSON.stringify({
            object: "card", id: closedCardId, status: "closed", type: "single_use",
            spend_limit_cents: 500, balance_cents: 0, last4: "4242", expiry: "12/29", created_at: "2026-12-10T00:00:00Z",
          }), { status: 200 });
        }
        if (m === "GET" && u.pathname === "/api/v2/cards/card_w1/credentials") {
          return new Response(JSON.stringify({
            object: "card_credentials", id: "card_w1", number: "4242424242424242", exp_month: "12", exp_year: "2029", cvc: "321", last4: "4242",
          }), { status: 200 });
        }
        return new Response(JSON.stringify({
          object: "card", id: "card_w1", status: "open", type: "single_use",
          spend_limit_cents: 500, balance_cents: 500, last4: "4242", expiry: "12/29", created_at: "2026-12-10T00:00:00Z",
        }), { status: 201 });
      },
    });
    const credsW = await agentCard.getCardCredentials("card_w1");
    if (!credsW.ok || credsW.credentials.number !== "4242424242424242" || oauthCalls !== 1) {
      throw new Error("payments workerd v2 OAuth + credentials failed: " + JSON.stringify({ credsW, oauthCalls }));
    }
    const badCard = await agentCard.issueCard({
      credential: { kind: "offline", proof: validCase.proof },
      userId: "usr_w1",
      amountCents: 500,
      currency: "USD",
    });
    if (badCard.ok || badCard.code !== "scope_unregistered") {
      throw new Error("payments workerd expected scope_unregistered for non-payment proof: " + JSON.stringify(badCard));
    }
    const rootPayScope = mandatePayments.buildPaymentScope({ maxCents: 1500, currency: "GBP" });
    const childPayScope = mandatePayments.buildPaymentScope({ maxCents: 800, currency: "GBP", rail: "agentcard" });
    if (!mandate.narrows([rootPayScope], childPayScope, { registry: mandatePayments.PAYMENT_MANDATE_REGISTRY })) {
      throw new Error("payments workerd narrows() check failed");
    }
    payGate.stateStore.registerResource({
      rail: "agentcard",
      kind: "virtual_card",
      resourceId: "card_w1",
      rootId: "root_w1",
      chainDigest: "chain_w1",
    });
    const cascade = await payGate.revokeRoot("root_w1");
    if (closedCardId !== "card_w1" || cascade.resources.length !== 1 || !cascade.resources[0]?.ok || oauthCalls !== 1) {
      throw new Error("payments workerd cascade revoke failed: " + JSON.stringify({ closedCardId, cascade, oauthCalls }));
    }

    console.log("workerd: " + summary.passed + "/" + summary.total + " golden vectors + " + cards.total + " card vectors over a SQLite Durable Object + executor/core + mcp + payments + Durable Object spend holds passed (zero nodejs_compat)");
  },
};
`;

const entryPath = join(WORK_DIR, "entry.mjs");
writeFileSync(entryPath, entrySource, "utf8");

const bundled = await Bun.build({
  entrypoints: [entryPath],
  outdir: WORK_DIR,
  naming: "worker.mjs",
  target: "browser",
  format: "esm",
  external: ["cloudflare:workers"],
  minify: false,
});

if (!bundled.success) {
  for (const log of bundled.logs) console.error(log);
  process.exit(1);
}

const capnp = `using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "mandate-vectors", worker = .mandateWorker),
    (name = "disk", disk = (path = "do", writable = true)),
  ],
);

const mandateWorker :Workerd.Worker = (
  modules = [
    (name = "worker.mjs", esModule = embed "worker.mjs"),
  ],
  compatibilityDate = "2026-10-01",
  durableObjectNamespaces = [
    (className = "SpendObject", uniqueKey = "spend", enableSql = true),
    (className = "CardHolds", uniqueKey = "card-holds", enableSql = true),
  ],
  durableObjectStorage = (localDisk = "disk"),
  bindings = [
    (name = "SPEND", durableObjectNamespace = "SpendObject"),
    (name = "CARD_HOLDS", durableObjectNamespace = "CardHolds"),
  ],
);
`;

const capnpPath = join(WORK_DIR, "workerd.capnp");
writeFileSync(capnpPath, capnp, "utf8");

const run = spawnSync("bunx", ["workerd", "test", "workerd.capnp"], { stdio: "inherit", cwd: WORK_DIR });
rmSync(WORK_DIR, { recursive: true, force: true });
process.exit(run.status ?? 1);
