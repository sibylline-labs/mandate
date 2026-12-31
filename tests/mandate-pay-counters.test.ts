import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Sql } from "apps";
import { createAppHandler, hostContext } from "apps/host";
import {
  attenuateOfflineProof,
  exportPrivateJwk,
  exportPublicJwk,
  generateP256KeyPair,
  type MandateOfflineProof,
} from "@sibylline-labs/mandate";
import { createSoftAuthenticator } from "@sibylline-labs/mandate/testing";
import { buildPaymentScope, createPaymentMandateGate, PAYMENT_MANDATE_REGISTRY } from "@sibylline-labs/mandate-payments";
import mandatePay from "../examples/mandate-pay/index.js";
import { createSqlitePaymentStateStore } from "../examples/mandate-pay/sqlite-store.js";
import { createSqliteAppStorage } from "./support/app-sqlite.js";

const MIGRATION = "migrations/0001_mandate_pay.sql";
const files = [
  { path: MIGRATION, content: readFileSync(join(import.meta.dir, "../examples/mandate-pay", MIGRATION), "utf8") },
];
const usd = (maxCents: number) => [buildPaymentScope({ maxCents, currency: "USD" })];

// admits: integration: the app once matched counters by chain or root digest, so a draw showed twice on the agent that made it and also on unrelated siblings; only a run across the app, its SQLite store and the gate shows that.
test("each listed Mandate shows its own and its sub-agents' draws, and nothing else", async () => {
  const { db, storage } = createSqliteAppStorage();
  const handler = createAppHandler(mandatePay);
  const invoke = async (body: Record<string, unknown>): Promise<unknown> => {
    const request = new Request("http://executor.local/", { method: "POST", body: JSON.stringify(body) });
    const app = { crossmint: [], agentcard: [], mandateAuthority: [] };
    const res = await handler(request, { ...hostContext({ app, user: {} }), storage, files });
    const envelope = (await res.json()) as { ok: boolean; value?: unknown };
    expect(envelope.ok).toBe(true);
    return envelope.value;
  };
  await invoke({ operation: "migrate" });

  const now = Math.floor(Date.now() / 1000);
  const [rootKey, agentKey, subKey, siblingKey] = await Promise.all([
    generateP256KeyPair(),
    generateP256KeyPair(),
    generateP256KeyPair(),
    generateP256KeyPair(),
  ]);
  const authenticator = await createSoftAuthenticator({ rpId: "localhost", origin: "https://localhost" });
  const root = await authenticator.signRootProof({
    request_id: "01J00000000000000000000709",
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
    scopes: usd(50_000),
    iat: now - 5,
    exp: now + 3600,
    max_depth: 2,
    max_uses: 10,
    cnf: { jwk: await exportPublicJwk(rootKey.publicKey) },
  });
  const delegate = async (parent: MandateOfflineProof, from: CryptoKeyPair, to: CryptoKeyPair, maxDepth: number) => {
    const terms = {
      scopes: usd(10_000),
      exp: now + 600,
      max_depth: maxDepth,
      max_uses: 5,
      cnf: { jwk: await exportPublicJwk(to.publicKey) },
    };
    const res = await attenuateOfflineProof(parent, await exportPrivateJwk(from.privateKey), terms, {
      now,
      registry: PAYMENT_MANDATE_REGISTRY,
    });
    if (!res.ok) throw new Error(res.detail);
    return res.proof;
  };
  const agent = await delegate(root, rootKey, agentKey, 1);
  const sub = await delegate(agent, agentKey, subKey, 0);
  const sibling = await delegate(root, rootKey, siblingKey, 0);
  for (const [label, proof] of Object.entries({ root, agent, sub, sibling })) {
    await invoke({
      operation: "call",
      tool: "mandate.storeProof",
      input: { label, proofJson: JSON.stringify(proof) },
    });
  }

  const sql = {
    ...storage.sql,
    transaction: <T>(work: (tx: typeof storage.sql) => T) => storage.transactionSync(() => work(storage.sql)),
  } as unknown as Sql;
  const gate = createPaymentMandateGate({ offline: { enrolledRootKeys: [root.root.public_key_jwk] }, stateStore: createSqlitePaymentStateStore(sql) });
  const draw = (proof: MandateOfflineProof, amountCents: number) =>
    gate.authorize({
      rail: "agentcard",
      operation: "issue_card",
      amountCents,
      currency: "USD",
      credential: { kind: "offline", proof },
      reserveSpend: true,
    });
  const counters = async () => {
    const listed = (await invoke({ operation: "call", tool: "mandate.list", input: {} })) as ReadonlyArray<{
      label: string;
      spentCents: number;
      usesCount: number;
    }>;
    return Object.fromEntries(listed.map((m) => [m.label, [m.spentCents, m.usesCount]]));
  };

  expect((await draw(agent, 4_000)).ok).toBe(true);
  expect(await counters()).toEqual({ root: [4_000, 1], agent: [4_000, 1], sub: [0, 0], sibling: [0, 0] });
  expect((await draw(sub, 6_000)).ok).toBe(true);
  const full = { root: [10_000, 2], agent: [10_000, 2], sub: [6_000, 1], sibling: [0, 0] };
  expect(await counters()).toEqual(full);
  expect(await draw(sub, 1)).toMatchObject({ ok: false, code: "cap_exceeded" });
  const released = await draw(sibling, 1_000);
  if (!released.ok) throw new Error(released.detail);
  gate.releaseReservation(released.reservationId);
  expect(await counters()).toEqual({ ...full, root: [10_000, 3], sibling: [0, 1] });
  db.close();
});
