/**
 * `node --expose-gc soak-node.mjs <samples> <ops> [leak]`: verify garbage and valid spends in one isolate,
 * and print the live heap after each batch. Reads the prepared inputs from stdin.
 */

import { readFileSync } from "node:fs";
import * as mandate from "../../../packages/core/dist/index.js";
import * as mcp from "../../../packages/mcp/dist/index.js";
import * as payments from "../../../packages/payments/dist/index.js";

const [samples, ops] = process.argv.slice(2, 4).map(Number);
const leaking = process.argv[4] === "leak";
const { now, options, valid, garbage } = JSON.parse(readFileSync(0, "utf8"));
const uncaught = [];
process.on("uncaughtException", (e) => uncaught.push(String(e)));
process.on("unhandledRejection", (e) => uncaught.push(String(e)));

let clock = now;
const replay = mandate.createMemoryReplayStore({ maxEntries: 500 });
const guard = mcp.createMcpMandateMiddleware({ scopeMapper: () => "mandate:tool:call?tool=pay", now: () => clock, offline: { ...options, maxLocalUseEntries: 500 } });
const leaked = [];
const outcomes = {};
const count = (k) => (outcomes[k] = (outcomes[k] ?? 0) + 1);

// Holds are finished in the batch that made them, and each batch has its own ledger, as each root has its own object.
async function batch(round) {
  const holds = payments.createLedgerSpendHoldStore({ store: mandate.createMemorySpendStore(), now: () => clock });
  for (let i = 0; i < ops; i += 1) {
    clock = now + (round % 50);
    if (i % 10 === 0) {
      const { input, chain } = valid[(i / 10) % valid.length];
      const id = `r${round}-${i}`;
      const res = await payments.verifyCardAuthorization({ ...input, request: { ...input.request, authorizationId: id } }, { ...options, now: () => clock });
      if (!res.ok) throw new Error(`valid authorization refused: ${res.code}`);
      const held = holds.reserve({ holdId: id, rootId: res.rootId, chainDigest: chain, scope: res.scope, amountCents: 1, currency: "USD", hops: res.hops, now: clock, expiresAt: clock + 60 });
      count(held.ok ? "held" : held.code);
      if (held.ok) holds.capture(res.rootId, id);
      replay.consume(id, clock + 5, clock);
    } else {
      const item = garbage[(round * ops + i) % garbage.length];
      const res = await mandate.verifyOfflineProof(item, { ...options, now: clock });
      const call = await guard.verify({ name: "pay", _meta: { mandate: item } });
      count(res.ok || call.ok ? "GARBAGE ACCEPTED" : "refused");
    }
    if (leaking) leaked.push(new Array(64).fill(i));
  }
}

const heap = [];
for (let round = 0; round < samples; round += 1) {
  await batch(round);
  globalThis.gc();
  globalThis.gc();
  heap.push(process.memoryUsage().heapUsed);
}
process.stdout.write(JSON.stringify({ heap, outcomes, uncaught, kept: leaked.length }));
