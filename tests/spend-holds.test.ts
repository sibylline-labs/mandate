import { describe, expect, test } from "bun:test";
import {
  createMemorySpendStore,
  createSpendLedger,
  createSqlSpendStore,
  parseMandateWakeRecord,
  planSpend,
  rootRequestDigest,
  type MandateWakeRecord,
  type SpendLedgerStore,
  type SpendPlan,
} from "../packages/core/src/index.js";
import { createMemoryAuthority, createSoftAuthenticator } from "../packages/core/src/testing/index.js";
import { sqliteStorage } from "./support/sqlite-storage.js";
import { runCheckThenChargeSchedule, runHoldSchedule, SPEND_REGISTRY, spendScope } from "./support/spend-schedules.js";

const SEEDS = 1000;
const NOW = 1_760_000_000;
const ctx = { registry: SPEND_REGISTRY };

const stores: ReadonlyArray<readonly [string, () => SpendLedgerStore]> = [
  ["memory", createMemorySpendStore],
  ["sqlite", () => createSqlSpendStore(sqliteStorage())],
];

const planOf = (max: number, amount: number): SpendPlan =>
  planSpend([{ id: "root", exp: NOW + 600, scopes: [spendScope(max)] }], spendScope(amount), ctx)!;

describe("seeded racing schedules", () => {
  // admits: algorithmic: proves the schedules reach the race; a harness that never overspends a naive design shows nothing.
  test("check-then-charge overspends within 20 seeds", () => {
    const broken = Array.from({ length: 20 }, (_, seed) => runCheckThenChargeSchedule(seed)).filter((r) => r.violations.length > 0);
    expect(broken.length).toBeGreaterThan(0);
  });

  // admits: algorithmic: overspend, double clearing, or a clear after revocation under interleaved retries, clock jumps and revocation.
  test.each(stores)(`%s store never overspends in ${SEEDS} seeds`, (_name, makeStore) => {
    const totals: Record<string, number> = {};
    for (let seed = 0; seed < SEEDS; seed += 1) {
      const { violations, counts } = runHoldSchedule(seed, makeStore());
      if (violations.length > 0) throw new Error(`seed ${seed}: ${violations.join("; ")}`);
      for (const [name, n] of Object.entries(counts)) totals[name] = (totals[name] ?? 0) + n;
    }
    // Every hazard must have occurred, or the run proved less than it claims.
    for (const hazard of ["captured", "released", "cap_exceeded", "revoked", "reserve_replayed", "capture_replayed", "capture_revoked", "capture_hold_expired", "ended_revoked"]) {
      expect([hazard, (totals[hazard] ?? 0) > 0]).toEqual([hazard, true]);
    }
  });
});

describe.each(stores)("spend ledger over the %s store", (_name, makeStore) => {
  // admits: algorithmic: a caller that groups ledger calls relies on an outer failure undoing the calls that had finished.
  test("an outer transaction undoes a finished inner reserve", () => {
    const store = makeStore();
    const ledger = createSpendLedger({ store, now: () => NOW });
    const reserve = (key: string) => ledger.reserve({ plan: planOf(500, 200), idempotency_key: key });
    expect(() =>
      store.transaction(() => {
        reserve("a");
        throw new Error("later step failed");
      }),
    ).toThrow("later step failed");
    expect(ledger.balance("root", spendScope(500))).toBeUndefined();
    expect(ledger.findHold("root", "a")).toBeUndefined();
    store.transaction(() => {
      reserve("b");
      expect(() => store.transaction(() => { reserve("c"); throw new Error("inner"); })).toThrow("inner");
    });
    expect(ledger.balance("root", spendScope(500))?.held).toBe(200);
  });

  // admits: algorithmic: an expired hold's money was given to another buyer, so a clock moving back must not let both capture.
  test("an expired hold stays ended when the clock runs backwards", () => {
    let clock = NOW;
    const ledger = createSpendLedger({ store: makeStore(), now: () => clock });
    const first = ledger.reserve({ plan: planOf(500, 500), idempotency_key: "a", ttl_seconds: 10 });
    clock += 10;
    const second = ledger.reserve({ plan: planOf(500, 500), idempotency_key: "b", ttl_seconds: 60 });
    clock -= 10;
    if (first._tag !== "held" || second._tag !== "held") throw new Error("both reserves should hold");
    expect(ledger.capture({ hold_id: first.hold.hold_id })).toEqual({ _tag: "refused", code: "hold_expired" });
    expect(ledger.capture({ hold_id: second.hold.hold_id })._tag).toBe("captured");
    expect(ledger.nextExpiry()).toBeNull();
  });

  // admits: algorithmic: partial capture arithmetic and the changed-retry conflicts, which decide whether money moves twice.
  test("a partial capture frees the remainder and changed retries are refused", () => {
    const ledger = createSpendLedger({ store: makeStore(), now: () => NOW });
    const res = ledger.reserve({ plan: planOf(500, 400), idempotency_key: "k" });
    if (res._tag !== "held") throw new Error("expected a hold");
    const hold_id = res.hold.hold_id;
    expect(ledger.reserve({ plan: planOf(500, 300), idempotency_key: "k" })).toEqual({ _tag: "refused", code: "idempotency_conflict" });
    expect(ledger.capture({ hold_id, amount: 401 })).toEqual({ _tag: "refused", code: "capture_exceeds_hold" });
    expect(ledger.capture({ hold_id, amount: 0.5 })).toEqual({ _tag: "refused", code: "invalid_spend" });
    expect(ledger.capture({ hold_id, amount: 150 })).toMatchObject({ _tag: "captured", replayed: false });
    expect(ledger.capture({ hold_id, amount: 150 })).toMatchObject({ _tag: "captured", replayed: true });
    expect(ledger.capture({ hold_id, amount: 400 })).toEqual({ _tag: "refused", code: "hold_not_active" });
    expect(ledger.balance("root", spendScope(500))).toMatchObject({ settled: 150, held: 0 });
    expect(ledger.reserve({ plan: planOf(500, 351), idempotency_key: "k2" })).toEqual({ _tag: "refused", code: "cap_exceeded" });
    expect(ledger.reserve({ plan: planOf(500, 350), idempotency_key: "k3" })._tag).toBe("held");
  });

  // admits: algorithmic: a failure between the bucket write and the hold write must leave no money held.
  test("a throw inside an operation leaves nothing behind", () => {
    const store = makeStore();
    const ledger = createSpendLedger({ store, now: () => NOW, newId: () => { throw new Error("no id"); } });
    expect(() => ledger.reserve({ plan: planOf(500, 400), idempotency_key: "k" })).toThrow("no id");
    expect(store.getBucket("root", spendScope(500))).toBeUndefined();
  });
});

// admits: boundary-io: the first use inside a caller's rolled-back transaction must not leave a store without tables.
test("the sqlite store survives a rollback of the transaction that created it", () => {
  const storage = sqliteStorage();
  const ledger = createSpendLedger({ store: createSqlSpendStore(storage), now: () => NOW });
  const abort = () => storage.transactionSync(() => { ledger.revoke(["root"]); throw new Error("abort"); });
  expect(abort).toThrow("abort");
  expect(ledger.nextExpiry()).toBeNull();
  expect(ledger.reserve({ plan: planOf(500, 500), idempotency_key: "k" })._tag).toBe("held");
});

// admits: algorithmic: the memory store hands out the rows it keeps, and an edited row would change what a capture settles.
test("rows returned by the memory store cannot be edited", () => {
  const ledger = createSpendLedger({ store: createMemorySpendStore(), now: () => NOW });
  const res = ledger.reserve({ plan: planOf(500, 10), idempotency_key: "k" });
  if (res._tag !== "held") throw new Error("expected a hold");
  Object.assign(res.hold, { amount: 9000 });
  expect(() => Object.assign(ledger.getHold(res.hold.hold_id)!, { amount: 9000 })).toThrow(TypeError);
  ledger.capture({ hold_id: res.hold.hold_id });
  expect(ledger.balance("root", spendScope(500))).toMatchObject({ settled: 10, held: 0 });
});

// admits: algorithmic: which signed scope is charged must not depend on scope order, and an uncapped hop must not read as unlimited.
test("planSpend charges the widest covering cap in any order and refuses an uncovered hop", () => {
  const scopes = [spendScope(200), spendScope(900), spendScope(5000, "EUR")];
  for (const order of [scopes, [...scopes].reverse()]) {
    const plan = planSpend([{ id: "root", exp: 9, scopes: order }, { id: "kid", exp: 7, scopes: [spendScope(300)] }], spendScope(150), ctx);
    expect(plan).toMatchObject({ amount: 150, exp: 7, budgets: [{ mandate_id: "root", max: 900 }, { mandate_id: "kid", max: 300 }] });
  }
  expect(planSpend([{ id: "root", exp: 9, scopes: [spendScope(100)] }], spendScope(150), ctx)).toBeNull();
  expect(planSpend([{ id: "root", exp: 9, scopes: ["mandate:work:admin?work_ref=github:acme/repo"] }], "mandate:work:admin?work_ref=github:acme/repo")).toBeNull();
});

describe("reference authority", () => {
  // admits: integration: holds, use charging, revocation and wake events across the real crypto awaits of the authority.
  test("racing buyers stay under the root cap, revocation stops capture, and each revoked node wakes its waiter", async () => {
    const events: Array<MandateWakeRecord> = [];
    const store = createMemorySpendStore();
    let diskFails = false;
    const markRevoked: typeof store.markRevoked = (id, at) => {
      if (diskFails) throw new Error("disk");
      store.markRevoked(id, at);
    };
    const authority = createMemoryAuthority({
      now: () => NOW,
      registry: SPEND_REGISTRY,
      spendStore: { ...store, markRevoked },
      onEvent: (event) => {
        events.push(event);
        throw new Error("the queue is down");
      },
    });
    const auth = await createSoftAuthenticator();
    authority.registerPasskey(auth.credentialId, auth.publicKeyJwk);
    const signer = { _tag: "member" as const, member_id: "mem_1" };
    const terms = { exp: NOW + 600, max_depth: 2, max_uses: 9, scopes: [spendScope(1000)] };

    const created = await authority.createRequest({ terms });
    const root = { request_id: created.request_id, iat: NOW, principal: signer, ...terms };
    const signed = await authority.signRequest(created.request_id, signer, await auth.signChallengeContract(await rootRequestDigest(root)));
    expect(signed._tag).toBe("signed");
    const claimed = await authority.claimRequest(created.request_id, created.claim_token);
    if (claimed._tag !== "minted") throw new Error(`claim: ${JSON.stringify(claimed)}`);

    const kids = await Promise.all(
      ["ses_a", "ses_b"].map(async (session) => {
        const child = { exp: NOW + 600, max_depth: 0, max_uses: 6, scopes: [spendScope(800)], principal: { _tag: "session" as const, session_id: "ses_root" } };
        const minted = await authority.mintChild({ parent: claimed.handle, session: "ses_root", child }, { _tag: "agent" });
        if (minted._tag !== "minted") throw new Error(`mint: ${JSON.stringify(minted)}`);
        return { session, handle: minted.handle, id: minted.mandate_id };
      }),
    );
    const buy = (i: number) => ({ ...kids[i % 2]!, scope: spendScope(300), idempotency_key: `buy-${i}` });
    const raced = await Promise.all([0, 1, 2, 3, 4, 5].map((i) => authority.reserveSpend(buy(i))));
    const held = raced.flatMap((r, i) => (r._tag === "held" ? [{ i, hold_id: r.hold.hold_id }] : []));
    expect(held).toHaveLength(3);
    expect(authority.spend.balance(claimed.mandate_id, spendScope(1000))).toMatchObject({ held: 900 });
    expect(authority.node(claimed.mandate_id)!.uses_spent).toBe(3);

    // A retry returns the first hold and costs no second use; another session cannot touch it.
    const [one, two] = held as [{ i: number; hold_id: string }, { i: number; hold_id: string }];
    expect(await authority.reserveSpend(buy(one.i))).toMatchObject({ _tag: "held", replayed: true, hold: { hold_id: one.hold_id } });
    expect(authority.node(claimed.mandate_id)!.uses_spent).toBe(3);
    expect(await authority.captureSpend({ ...buy(one.i), session: "ses_thief", hold_id: one.hold_id })).toEqual({ _tag: "refused", code: "mandate_out_of_path" });
    expect(await authority.captureSpend({ ...buy(one.i + 1), hold_id: one.hold_id })).toEqual({ _tag: "refused", code: "unknown_hold" });

    expect((await authority.captureSpend({ ...buy(one.i), hold_id: one.hold_id }))._tag).toBe("captured");
    // A revoke that fails in storage must stay open to a retry.
    diskFails = true;
    await expect(authority.revoke(claimed.mandate_id)).rejects.toThrow("disk");
    diskFails = false;
    const late = authority.captureSpend({ ...buy(two.i), hold_id: two.hold_id }); // in flight when the root is revoked
    const { revoked } = await authority.revoke(claimed.mandate_id);
    expect(await late).toEqual({ _tag: "refused", code: "revoked" });
    expect(authority.spend.balance(claimed.mandate_id, spendScope(1000))).toMatchObject({ settled: 300, held: 0 });
    // The money moved before the revocation, so a retry still learns that it did.
    expect(await authority.captureSpend({ ...buy(one.i), hold_id: one.hold_id })).toMatchObject({ _tag: "captured", replayed: true });

    expect(new Set(revoked)).toEqual(new Set([claimed.mandate_id, ...kids.map((k) => k.id)]));
    expect(events.map((e) => e.bus.delivery_id)).toEqual([
      `mandate:request:${created.request_id}:signed`,
      ...revoked.map((id) => `mandate:node:${id}:revoked`),
    ]);
    expect(events[0]!.bus).toMatchObject({ type: "mandate.request", action: "signed", actor: "mem_1", url: created.sign_url });
    for (const event of events) expect(parseMandateWakeRecord(JSON.parse(JSON.stringify(event)))).toEqual(event);
  });
});
