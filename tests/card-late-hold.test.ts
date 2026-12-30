import { beforeAll, describe, expect, test } from "bun:test";
import { createMemorySpendStore, createSqlSpendStore, exportPublicJwk, generateP256KeyPair, type MandateOfflineProof } from "@sibylline-labs/mandate";
import { createSoftAuthenticator } from "@sibylline-labs/mandate/testing";
import {
  buildPaymentScope,
  createCardAuthorizer,
  createLedgerSpendHoldStore,
  createMemorySpendHoldStore,
  verifyCardReceipt,
  type CardAuthorizerOptions,
  type LedgerSpendHoldStore,
  type SpendHoldStore,
} from "@sibylline-labs/mandate-payments";
import { sqliteStorage } from "./support/sqlite-storage.js";

const NOW = 1_800_000_000;
const RP = { expectedRpId: "cards.example", expectedOrigin: "https://cards.example" };

let holder: Awaited<ReturnType<typeof createSoftAuthenticator>>;
let receiptKey: CryptoKeyPair;
beforeAll(async () => {
  holder = await createSoftAuthenticator({ rpId: RP.expectedRpId, origin: RP.expectedOrigin });
  receiptKey = await generateP256KeyPair();
});

async function proofOf(scopes: ReadonlyArray<string>, maxUses: number): Promise<MandateOfflineProof> {
  const agent = await generateP256KeyPair();
  return holder.signRootProof({
    request_id: "01J00000000000000000000902",
    iat: NOW - 60,
    exp: NOW + 86_400,
    max_depth: 1,
    max_uses: maxUses,
    scopes: [...scopes],
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
    cnf: { jwk: await exportPublicJwk(agent.publicKey) },
  });
}

/** An authorizer whose store answers only when the test says so. */
async function slowCard(inner: SpendHoldStore, proof: MandateOfflineProof) {
  const gates: Array<() => void> = [];
  const late: Array<Promise<void>> = [];
  let rootId = "";
  const options = (holds: SpendHoldStore, extra: Partial<CardAuthorizerOptions>): CardAuthorizerOptions => ({
    ...RP,
    holds,
    now: () => NOW,
    receiptKey: { kid: "r1", privateKey: receiptKey.privateKey },
    ...extra,
  });
  const slow = createCardAuthorizer(
    options(
      {
        ...inner,
        reserve: async (request) => {
          rootId = request.rootId;
          await new Promise<void>((open) => gates.push(open));
          return inner.reserve(request);
        },
      },
      { holdTimeoutMs: 1, waitUntil: (work) => void late.push(work) },
    ),
  );
  const fast = createCardAuthorizer(options(inner, {}));
  const purchase = (id: string, amountCents: number) => ({
    request: { authorizationId: id, amountCents, currency: "USD" as const, mcc: "5411" },
    proof,
    enrolledPasskeys: [holder.publicKeyJwk],
  });
  return {
    rootId: () => rootId,
    timeOut: async (id: string, cents: number) => {
      const decision = await slow.authorize(purchase(id, cents));
      expect(decision).toMatchObject({ approved: false, code: "hold_unavailable", responseCode: "91", hold: null });
    },
    /** Let the oldest unanswered `reserve` commit, and see its withdrawal through. */
    land: async () => {
      gates.shift()!();
      await late.shift();
    },
    buy: async (id: string, cents: number) => (await fast.authorize(purchase(id, cents))).code,
    decide: (id: string, cents: number) => fast.authorize(purchase(id, cents)),
  };
}

const usd = (maxCents: number, mcc?: string) => buildPaymentScope({ maxCents, currency: "USD", ...(mcc !== undefined ? { mcc } : {}) });
const stores: ReadonlyArray<readonly [string, (now?: () => number) => LedgerSpendHoldStore]> = [
  ["memory", (now = () => NOW) => createLedgerSpendHoldStore({ store: createMemorySpendStore(), now })],
  ["sqlite", (now = () => NOW) => createLedgerSpendHoldStore({ store: createSqlSpendStore(sqliteStorage()), now })],
];

describe.each(stores)("a hold that lands after the deadline, over the %s store", (_name, makeHolds) => {
  // admits: algorithmic: the network never reverses a decline, so a late hold used to keep the money for seven days and the use for good.
  test("gives back its money and its use, once", async () => {
    const holds = makeHolds();
    const card = await slowCard(holds, await proofOf([usd(1000), usd(1000, "5411")], 1));
    await card.timeOut("late", 1000);
    await card.land();
    expect(holds.abort(card.rootId(), "late")).toBe(false);
    expect(await card.buy("late", 1000)).toBe("hold_conflict");
    expect(await card.buy("next", 1000)).toBe("approved");
    expect(await card.buy("last", 1)).toBe("exhausted");
  });

  // admits: algorithmic: withdrawing the first attempt must not end a hold that a retransmission has since been approved on.
  test("stands when a retransmission was approved on it", async () => {
    const holds = makeHolds();
    const card = await slowCard({ ...holds, abort: undefined }, await proofOf([usd(1000)], 5));
    await card.timeOut("a", 1000);
    await card.land();
    expect(await card.buy("a", 1000)).toBe("approved");
    expect(holds.abort(card.rootId(), "a")).toBe(false);
    expect(await card.buy("b", 1)).toBe("cap_exceeded");
    expect(holds.capture(card.rootId(), "a")).toBe(true);
    expect(holds.abort(card.rootId(), "a")).toBe(false);
    expect(await card.buy("b", 1)).toBe("cap_exceeded");
  });

  // admits: algorithmic: the late answer to a retransmission is a replay; the approval before it must survive, and two late attempts must still free the hold.
  test("ends only when every attempt that reached it was late", async () => {
    const card = await slowCard(makeHolds(), await proofOf([usd(1000)], 2));
    expect(await card.buy("a", 600)).toBe("approved");
    await card.timeOut("a", 600);
    await card.land();
    expect(await card.buy("b", 401)).toBe("cap_exceeded");

    await card.timeOut("c", 400);
    await card.timeOut("c", 400);
    await card.land();
    await card.land();
    expect(await card.buy("d", 400)).toBe("approved");
  });

  // admits: algorithmic: a hold that lapsed before its withdrawal has no money left to free but still owes the use, and only once.
  test("gives back the use even when it lapsed first", async () => {
    let clock = NOW;
    const holds = makeHolds(() => clock);
    const card = await slowCard({ ...holds, abort: undefined }, await proofOf([usd(1000)], 1));
    await card.timeOut("late", 1000);
    await card.land();
    clock += 8 * 86_400;
    expect(holds.abort(card.rootId(), "late")).toBe(true);
    expect(holds.abort(card.rootId(), "late")).toBe(false);
    expect(await card.buy("next", 1000)).toBe("approved");
    expect(await card.buy("last", 1)).toBe("exhausted");
  });
});

// admits: boundary-io: the withdrawal runs after the answer has gone out, so its failure must not become an unhandled rejection.
test("a withdrawal that fails, is missing, or follows a refusal leaves the decline alone", async () => {
  const proof = await proofOf([usd(1000)], 5);
  let aborts = 0;
  const abort = () => {
    aborts += 1;
    throw new Error("storage reset");
  };
  const ok = { ok: true, expiresAt: NOW + 1, replayed: false } as const;
  const stores: ReadonlyArray<SpendHoldStore> = [
    { reserve: () => ok, abort },
    { reserve: () => ok },
    { reserve: () => ({ ok: false, code: "cap_exceeded" }), abort },
    { reserve: () => { throw new Error("storage reset"); }, abort },
  ];
  for (const store of stores) {
    const card = await slowCard(store, proof);
    await card.timeOut("x", 100);
    await card.land();
  }
  expect(aborts).toBe(1);
});

// admits: integration: the receipt states a limit to the cardholder, so it must be the one that bound the purchase and not the least literal.
test("the receipt names the tightest cap that was charged", async () => {
  const card = await slowCard(createMemorySpendHoldStore(), await proofOf([usd(100), usd(1000), usd(5000, "5411")], 5));
  const decision = await card.decide("a", 200);
  const receipt = await verifyCardReceipt(decision.receipt!, await exportPublicJwk(receiptKey.publicKey));
  expect(receipt).toMatchObject({ ok: true, receipt: { covered_by: usd(1000) } });
  expect(await card.buy("b", 801)).toBe("cap_exceeded");
  expect(await card.buy("c", 1001)).toBe("cap_exceeded");
});
