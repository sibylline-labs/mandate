/**
 * Latency gate for the JIT card authorizer.
 *
 *   pure  p99 < 10ms   `verifyCardAuthorization` in this process, 2-link chain
 *   e2e   p99 < 100ms  HTTP -> workerd -> verify -> Durable Object hold (persisted to disk) -> signed receipt
 *
 * The e2e run is on loopback, so it measures compute and storage and excludes the network
 * distance between a card processor, the Worker, and the Durable Object.
 *
 *   bun run build && bun run bench:card
 */

import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import {
  attenuateOfflineProof,
  exportPrivateJwk,
  exportPublicJwk,
  generateP256KeyPair,
  type MandateOfflineProof,
  type P256PublicJwk,
} from "../packages/core/dist/index.js";
import { createSoftAuthenticator } from "../packages/core/dist/testing/index.js";
import {
  buildPaymentScope,
  PAYMENT_MANDATE_REGISTRY,
  verifyCardAuthorization,
  type CardAuthorizationDecision,
} from "../packages/payments/dist/index.js";

const PURE_P99_MS = 10;
const E2E_P99_MS = 100;
const WARMUP = 50;
const SAMPLES = 500;
const CONCURRENCY = 8;
const RP = { expectedRpId: "cards.example", expectedOrigin: "https://cards.example" };
const WORK_DIR = join(process.cwd(), "data/bench-card-jit");

interface Card {
  readonly proof: MandateOfflineProof;
  readonly enrolledPasskeys: ReadonlyArray<P256PublicJwk>;
}

/** A card whose holder's passkey delegates to an agent, which delegates to a sub-agent. */
async function issueCard(index: number): Promise<Card> {
  const holder = await createSoftAuthenticator({ rpId: RP.expectedRpId, origin: RP.expectedOrigin });
  const scopes = [buildPaymentScope({ maxCents: 1_000_000, currency: "USD", mcc: ["5411", "5812"] })];
  const now = Math.floor(Date.now() / 1000);
  let key = await generateP256KeyPair();
  let proof = await holder.signRootProof({
    request_id: `01J0000000000000000000${String(1000 + index)}`,
    iat: now - 60,
    exp: now + 3600,
    max_depth: 2,
    max_uses: 100,
    scopes,
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
    cnf: { jwk: await exportPublicJwk(key.publicKey) },
  });
  for (const max_depth of [1, 0]) {
    const next = await generateP256KeyPair();
    const res = await attenuateOfflineProof(
      proof,
      await exportPrivateJwk(key.privateKey),
      { scopes, max_depth, cnf: { jwk: await exportPublicJwk(next.publicKey) } },
      { expectedRpId: RP.expectedRpId, registry: PAYMENT_MANDATE_REGISTRY },
    );
    if (!res.ok) throw new Error(`delegation failed: ${res.code}`);
    proof = res.proof;
    key = next;
  }
  return { proof, enrolledPasskeys: [holder.publicKeyJwk] };
}

const authorizationFor = (card: Card, id: string) => ({
  request: { authorizationId: id, amountCents: 1299, currency: "USD" as const, mcc: "5411", merchantName: "Corner Shop" },
  ...card,
});

function report(name: string, samples: ReadonlyArray<number>, budgetMs: number): boolean {
  const sorted = [...samples].sort((a, b) => a - b);
  const at = (q: number): number => sorted[Math.ceil(sorted.length * q) - 1]!;
  const ok = at(0.99) < budgetMs;
  console.log(
    `${ok ? "PASS" : "FAIL"}  ${name}: n=${sorted.length} p50=${at(0.5).toFixed(2)}ms p99=${at(0.99).toFixed(2)}ms max=${at(1).toFixed(2)}ms (budget p99 < ${budgetMs}ms)`,
  );
  return ok;
}

async function benchPure(card: Card): Promise<boolean> {
  const samples: Array<number> = [];
  for (let i = 0; i < WARMUP + SAMPLES; i += 1) {
    const started = performance.now();
    const res = await verifyCardAuthorization(authorizationFor(card, `pure-${i}`), RP);
    const elapsed = performance.now() - started;
    if (!res.ok) throw new Error(`pure verification declined: ${res.code}`);
    if (i >= WARMUP) samples.push(elapsed);
  }
  return report("pure verify", samples, PURE_P99_MS);
}

const WORKER_SOURCE = `
import { DurableObject } from "cloudflare:workers";
import { createSqlSpendStore } from "../../packages/core/dist/index.js";
import { createCardAuthorizer, createLedgerSpendHoldStore } from "../../packages/payments/dist/index.js";

// One object per mandate root. The output gate holds each reply until the write is on disk.
export class Holds extends DurableObject {
  holds = createLedgerSpendHoldStore({ store: createSqlSpendStore(this.ctx.storage) });
  reserve(request) {
    return this.holds.reserve(request);
  }
}

let authorizer;
export default {
  async fetch(request, env) {
    if (request.method === "GET") return new Response("ready");
    authorizer ??= createCardAuthorizer({
      ...${JSON.stringify(RP)},
      holds: { reserve: (hold) => env.HOLDS.get(env.HOLDS.idFromName(hold.rootId)).reserve(hold) },
      receiptKey: { kid: "bench", privateKey: JSON.parse(env.RECEIPT_KEY) },
    });
    return Response.json(await authorizer.authorize(await request.json()));
  },
};
`;

function freePort(): number {
  const probe = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response() });
  const { port } = probe;
  probe.stop(true);
  if (port === undefined) throw new Error("no free port");
  return port;
}

async function benchEndToEnd(cards: ReadonlyArray<Card>): Promise<boolean> {
  rmSync(WORK_DIR, { recursive: true, force: true });
  mkdirSync(join(WORK_DIR, "objects"), { recursive: true });
  writeFileSync(join(WORK_DIR, "entry.mjs"), WORKER_SOURCE);
  const bundled = await Bun.build({
    entrypoints: [join(WORK_DIR, "entry.mjs")],
    outdir: WORK_DIR,
    naming: "worker.mjs",
    target: "browser",
    format: "esm",
    external: ["cloudflare:workers"],
  });
  if (!bundled.success) throw new Error(bundled.logs.join("\n"));

  const receiptKey = await exportPrivateJwk((await generateP256KeyPair()).privateKey);
  const port = freePort();
  writeFileSync(
    join(WORK_DIR, "workerd.capnp"),
    `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "main", worker = .main),
    (name = "objects", disk = (path = ${JSON.stringify(join(WORK_DIR, "objects"))}, writable = true)),
  ],
  sockets = [(name = "http", address = "127.0.0.1:${port}", http = (), service = "main")],
);
const main :Workerd.Worker = (
  modules = [(name = "worker.mjs", esModule = embed "worker.mjs")],
  compatibilityDate = "2026-10-01",
  bindings = [
    (name = "HOLDS", durableObjectNamespace = "Holds"),
    (name = "RECEIPT_KEY", text = ${JSON.stringify(JSON.stringify(receiptKey))}),
  ],
  durableObjectNamespaces = [(className = "Holds", uniqueKey = "bench-holds", enableSql = true)],
  durableObjectStorage = (localDisk = "objects"),
);
`,
  );

  const { default: workerdBin } = createRequire(import.meta.url)("workerd") as { readonly default: string };
  const server = Bun.spawn([workerdBin, "serve", join(WORK_DIR, "workerd.capnp")], { stdout: "inherit", stderr: "inherit" });
  const url = `http://127.0.0.1:${port}/`;
  try {
    for (let attempt = 0; ; attempt += 1) {
      const up = await fetch(url).then((res) => res.ok, () => false);
      if (up) break;
      if (attempt >= 100 || server.exitCode !== null) throw new Error("workerd did not start");
      await Bun.sleep(100);
    }
    const samples: Array<number> = [];
    let next = 0;
    const client = async (): Promise<void> => {
      while (next < WARMUP + SAMPLES) {
        const i = next;
        next += 1;
        const body = JSON.stringify(authorizationFor(cards[i % cards.length]!, `e2e-${i}`));
        const started = performance.now();
        const decision = (await (await fetch(url, { method: "POST", body })).json()) as CardAuthorizationDecision;
        const elapsed = performance.now() - started;
        if (!decision.approved || decision.hold?.replayed !== false || decision.receipt === null) {
          throw new Error(`e2e authorization declined: ${decision.code}`);
        }
        if (i >= WARMUP) samples.push(elapsed);
      }
    };
    await Promise.all(Array.from({ length: CONCURRENCY }, client));
    return report(`e2e with Durable Object hold, ${CONCURRENCY} clients`, samples, E2E_P99_MS);
  } finally {
    server.kill();
    await server.exited;
    rmSync(WORK_DIR, { recursive: true, force: true });
  }
}

const cards = await Promise.all(Array.from({ length: 10 }, (_, i) => issueCard(i)));
const pure = await benchPure(cards[0]!);
const e2e = await benchEndToEnd(cards);
process.exit(pure && e2e ? 0 : 1);
