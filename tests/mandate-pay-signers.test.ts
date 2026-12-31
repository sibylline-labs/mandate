import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createAppHandler, hostContext } from "apps/host";
import mandatePay from "../examples/mandate-pay/index.js";
import { generateEphemeralHolderKey, signWithSimulatedKey } from "../examples/mandate-pay/ui/passkey.js";
import { createSqliteAppStorage } from "./support/app-sqlite.js";

const MIGRATION = "migrations/0001_mandate_pay.sql";
const files = [
  { path: MIGRATION, content: readFileSync(join(import.meta.dir, "../examples/mandate-pay", MIGRATION), "utf8") },
];

async function startApp() {
  const { storage } = createSqliteAppStorage();
  const handler = createAppHandler(mandatePay);
  const invoke = async (body: Record<string, unknown>): Promise<unknown> => {
    const request = new Request("http://executor.local/", { method: "POST", body: JSON.stringify(body) });
    const app = { crossmint: [], agentcard: [], mandateAuthority: [] };
    const res = await handler(request, { ...hostContext({ app, user: {} }), storage, files });
    return res.json();
  };
  await invoke({ operation: "migrate" });
  return (tool: string, input: Record<string, unknown>) => invoke({ operation: "call", tool, input });
}

// admits: integration: a root signed in an encoding core refuses fails every case as `invalid_signature`, which still looks blocked; only a run through the app, the payment gate and the core verifier shows each case failing for its own reason.
test("the attack lab blocks each case for its own reason", async () => {
  const call = await startApp();
  expect(await call("mandate.simulateAttack", {})).toMatchObject({
    ok: true,
    value: {
      allBlocked: true,
      cases: [{ code: "widened" }, { code: "not_covered" }, { code: "invalid_signature" }, { code: "cap_exceeded" }],
    },
  });
});

// admits: integration: the page signs and the server verifies, and both sides type the signature as a string; only the round trip shows the bytes are ones the verifier accepts.
test("the app stores a proof signed in Simulated key mode", async () => {
  const call = await startApp();
  const now = Math.floor(Date.now() / 1000);
  const proofJson = await signWithSimulatedKey(
    {
      request_id: "01J00000000000000000000709",
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
      iat: now,
      exp: now + 600,
      max_depth: 1,
      max_uses: 1,
      scopes: ["mandate:payments:spend?currency=GBP&max=2000"],
    },
    "localhost",
    "http://localhost",
    await generateEphemeralHolderKey(),
  );
  expect(await call("mandate.storeProof", { label: "simulated", proofJson })).toMatchObject({
    ok: true,
    value: { ok: true },
  });
});
