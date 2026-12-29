import { describe, expect, test } from "bun:test";
import {
  attenuateOfflineProof,
  exportPrivateJwk,
  exportPublicJwk,
  generateP256KeyPair,
  type MandateOfflineProof,
} from "@sibylline-labs/mandate";
import { createSoftAuthenticator } from "@sibylline-labs/mandate/testing";
import {
  buildPaymentScope,
  createCardAuthorizer,
  createMemorySpendHoldStore,
  createPaymentMandateGate,
  PAYMENT_MANDATE_REGISTRY,
  type CardAuthorizerOptions,
  type SpendHoldStore,
} from "@sibylline-labs/mandate-payments";

const NOW = 1_800_000_000;
const RP = { expectedRpId: "cards.example", expectedOrigin: "https://cards.example" };

async function setup(capCents: number, mcc?: string) {
  const holder = await createSoftAuthenticator({ rpId: RP.expectedRpId, origin: RP.expectedOrigin });
  const agent = await generateP256KeyPair();
  const proof = await holder.signRootProof({
    request_id: "01J00000000000000000000902",
    iat: NOW - 60,
    exp: NOW + 86_400 * 30,
    max_depth: 3,
    max_uses: 100,
    scopes: [buildPaymentScope({ maxCents: capCents, currency: "USD", ...(mcc !== undefined ? { mcc } : {}) })],
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
    cnf: { jwk: await exportPublicJwk(agent.publicKey) },
  });
  const receipt = await generateP256KeyPair();
  let clock = NOW;
  const authorizerFor = (holds: SpendHoldStore, extra: Partial<CardAuthorizerOptions> = {}) =>
    createCardAuthorizer({
      ...RP,
      holds,
      now: () => clock,
      receiptKey: { kid: "r1", privateKey: receipt.privateKey },
      ...extra,
    });
  const purchase = (id: string, amountCents: number, using: MandateOfflineProof = proof) => ({
    request: { authorizationId: id, amountCents, currency: "USD" as const, mcc: "5411" },
    proof: using,
    enrolledPasskeys: [holder.publicKeyJwk],
  });
  return { agent, proof, authorizerFor, purchase, advance: (seconds: number) => void (clock += seconds) };
}

async function delegate(parent: MandateOfflineProof, key: CryptoKey, capCents: number, depth: number) {
  const next = await generateP256KeyPair();
  const res = await attenuateOfflineProof(
    parent,
    await exportPrivateJwk(key),
    {
      scopes: [buildPaymentScope({ maxCents: capCents, currency: "USD" })],
      max_depth: depth,
      cnf: { jwk: await exportPublicJwk(next.publicKey) },
    },
    { now: NOW, expectedRpId: RP.expectedRpId, registry: PAYMENT_MANDATE_REGISTRY },
  );
  if (!res.ok) throw new Error(res.code);
  return { proof: res.proof, key: next.privateKey };
}

describe("JIT card authorizer", () => {
  // admits: integration: 40 authorizations race for a cap that fits 10; any await between the store's check and write would approve more.
  test("racing purchases never exceed the cumulative cap", async () => {
    const { authorizerFor, purchase } = await setup(1000);
    const authorizer = authorizerFor(createMemorySpendHoldStore());
    const results = await Promise.all(Array.from({ length: 40 }, (_, i) => authorizer.authorize(purchase(`a${i}`, 100))));
    expect(results.filter((r) => r.approved)).toHaveLength(10);
    expect(new Set(results.filter((r) => !r.approved).map((r) => r.code))).toEqual(new Set(["cap_exceeded"]));
  });

  // admits: algorithmic: an agent's own spend and its sub-agent's spend must hit one bucket, although the agent is the leaf of one chain and a parent in the other.
  test("a delegated cap is shared by the agent and its sub-agents", async () => {
    const { agent, proof, authorizerFor, purchase } = await setup(50_000);
    const a = await delegate(proof, agent.privateKey, 1000, 2);
    const b = await delegate(a.proof, a.key, 1000, 1);
    const authorizer = authorizerFor(createMemorySpendHoldStore());
    expect((await authorizer.authorize(purchase("agent", 1000, a.proof))).approved).toBe(true);
    expect((await authorizer.authorize(purchase("sub", 1, b.proof))).code).toBe("cap_exceeded");
    expect((await authorizer.authorize(purchase("root", 1000))).approved).toBe(true);
  });

  // admits: algorithmic: hold lifecycle arithmetic; an expired or released hold frees its amount, a captured one never does.
  test("expiry and release free the cap, capture keeps it", async () => {
    const { authorizerFor, purchase, advance } = await setup(1000);
    const holds = createMemorySpendHoldStore();
    let rootId = "";
    const authorizer = authorizerFor(
      { reserve: (r) => ((rootId = r.rootId), holds.reserve(r)) },
      { holdTtlSeconds: 60 },
    );
    const run = async (id: string, cents: number) => (await authorizer.authorize(purchase(id, cents))).code;

    expect(await run("one", 1000)).toBe("approved");
    expect(holds.release(rootId, "one")).toBe(true);
    expect(await run("one", 1000)).toBe("hold_conflict");
    expect(await run("two", 1000)).toBe("approved");
    advance(60);
    expect(await run("three", 1000)).toBe("approved");
    expect(holds.capture(rootId, "three", 1001)).toBe(false);
    expect(holds.capture(rootId, "three", 400)).toBe(true);
    advance(60);
    expect(await run("four", 601)).toBe("cap_exceeded");
    expect(await run("five", 600)).toBe("approved");
  });

  // admits: boundary-io: the hold store is a remote call; a throw or a stall must decline inside the deadline instead of rejecting or hanging.
  test("a failing or slow hold store declines with a signed receipt", async () => {
    const { authorizerFor, purchase } = await setup(1000);
    const broken = authorizerFor({ reserve: () => { throw new Error("storage reset"); } });
    const stalled = authorizerFor({ reserve: () => new Promise(() => {}) }, { holdTimeoutMs: 5 });
    for (const authorizer of [broken, stalled]) {
      const decision = await authorizer.authorize(purchase("x", 100));
      expect(decision).toMatchObject({ approved: false, code: "hold_unavailable", responseCode: "91", hold: null });
      expect(decision.receipt).not.toBeNull();
    }
  });

  // admits: integration: an MCC-bound mandate must not be spendable through rails that never state a merchant category.
  test("the outbound payment gate refuses an MCC-bound mandate", async () => {
    const { proof } = await setup(1000, "5411");
    const gate = createPaymentMandateGate({ offline: RP, now: () => NOW });
    const result = await gate.authorize({
      rail: "agentcard",
      operation: "issue",
      amountCents: 100,
      currency: "USD",
      credential: { kind: "offline", proof },
      reserveSpend: true,
    });
    expect(result).toMatchObject({ ok: false, code: "not_covered" });
  });
});
