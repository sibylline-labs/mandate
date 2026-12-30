import { describe, expect, test } from "bun:test";
import {
  createMemorySpendStore,
  createSpendLedger,
  createSqlSpendStore,
  planSpend,
  spendCapsOf,
  type SpendLedgerStore,
} from "@sibylline-labs/mandate";
import { buildPaymentScope, PAYMENT_MANDATE_REGISTRY } from "@sibylline-labs/mandate-payments";
import { sqliteStorage } from "./support/sqlite-storage.js";

const NOW = 1_800_000_000;
const ctx = { registry: PAYMENT_MANDATE_REGISTRY };
const usd = (maxCents: number, mcc?: string | ReadonlyArray<string>) => buildPaymentScope({ maxCents, currency: "USD", ...(mcc !== undefined ? { mcc } : {}) });

const stores: ReadonlyArray<readonly [string, () => SpendLedgerStore]> = [
  ["memory", createMemorySpendStore],
  ["sqlite", () => createSqlSpendStore(sqliteStorage())],
];

describe.each(stores)("overlapping scopes on one hop over the %s store", (_name, makeStore) => {
  const buyer = (scopes: ReadonlyArray<string>) => {
    const ledger = createSpendLedger({ store: makeStore(), now: () => NOW });
    let n = 0;
    const buy = (amount: number, mcc?: string | ReadonlyArray<string>) => {
      const plan = planSpend([{ id: "root", exp: NOW + 600, scopes }], usd(amount, mcc), ctx);
      if (plan === null) return "not_covered";
      const res = ledger.reserve({ plan, idempotency_key: `k${(n += 1)}` });
      return res._tag === "refused" ? res.code : res.hold.hold_id;
    };
    return { ledger, buy };
  };

  // admits: algorithmic: charging one bucket per purchase let k overlapping scopes add up to the sum of their caps.
  test("a purchase counts against every cap that describes it, and a release returns all of them", () => {
    for (const scopes of [[usd(2000), usd(1000, "5411")], [usd(1000, "5411"), usd(2000)]]) {
      const { ledger, buy } = buyer(scopes);
      const grocery = buy(1000, "5411");
      expect(buy(1, "5411")).toBe("cap_exceeded");
      expect(buy(1001, "5999")).toBe("cap_exceeded");
      expect(ledger.balance("root", usd(2000))?.held).toBe(1000);
      expect(ledger.release(grocery)._tag).toBe("released");
      expect(ledger.balance("root", usd(2000))?.held).toBe(0);
      expect(ledger.balance("root", usd(1000, "5411"))?.held).toBe(0);
      expect(buy(2000, "5999")).not.toBe("cap_exceeded");
      expect(buy(1, "5411")).toBe("cap_exceeded");
    }
  });

  // admits: algorithmic: the least literal ("max=100") used to take small purchases, so it filled up while "max=1000" stood empty and the two together let 1100 through.
  test("scopes that differ only in max are one cap, the largest, whatever the amount", () => {
    const { buy } = buyer([usd(100), usd(1000)]);
    expect(buy(100, "5411")).not.toBe("cap_exceeded");
    expect(buy(50, "5411")).not.toBe("cap_exceeded");
    expect(buy(851, "5411")).toBe("cap_exceeded");
    expect(buy(850, "5411")).not.toBe("cap_exceeded");
    expect(buy(1, "5411")).toBe("cap_exceeded");
  });

  // admits: algorithmic: a cap that ignored purchases over its own max could be stepped around by asking for more.
  test("a purchase too large for one matching cap is refused, not routed past it", () => {
    const { buy } = buyer([usd(1000), usd(5000, "5411")]);
    expect(buy(1001, "5411")).toBe("cap_exceeded");
    expect(buy(1000, "5411")).not.toBe("cap_exceeded");
    expect(buy(1001, "5999")).toBe("not_covered");
  });

  // admits: algorithmic: a purchase that hid its category, or named several, was charged only to the wide scope and escaped the narrow cap.
  test("leaving a limit out, or stating it broadly, does not avoid its cap", () => {
    for (const mcc of [undefined, ["5411", "5999"]]) {
      const { buy } = buyer([usd(5000), usd(100, "5411")]);
      expect(buy(101, mcc)).toBe("cap_exceeded");
      expect(buy(100, mcc)).not.toBe("cap_exceeded");
      expect(buy(1, "5411")).toBe("cap_exceeded");
      expect(buy(4900, "5999")).not.toBe("cap_exceeded");
    }
  });

  // admits: algorithmic: a bucket listed twice in a hand-built plan is checked twice but written once, which would undercount.
  test("a plan that lists one bucket twice is refused", () => {
    const ledger = createSpendLedger({ store: makeStore(), now: () => NOW });
    const budget = { mandate_id: "root", scope: usd(100), max: 100 };
    const plan = { scope: usd(60), amount: 60, exp: NOW + 600, budgets: [budget, budget] };
    expect(ledger.reserve({ plan, idempotency_key: "k" })).toEqual({ _tag: "refused", code: "invalid_spend" });
  });
});

// admits: algorithmic: an uncapped or unrelated scope must neither cap a spend nor make it look covered.
test("spendCapsOf ignores scopes that do not describe the spend", () => {
  const eur = buildPaymentScope({ maxCents: 9000, currency: "EUR" });
  expect(spendCapsOf([eur, usd(500), "mandate:work:admin?work_ref=github:acme/repo"], usd(100, "5411"), ctx)).toEqual([{ scope: usd(500), max: 500 }]);
  expect(spendCapsOf([eur], usd(100), ctx)).toBeNull();
  const at = (maxCents: number, merchant: string) => buildPaymentScope({ maxCents, currency: "USD", merchant });
  const [shop, aisle, other] = [at(50, "url:shop.example"), at(50, "url:shop.example/a"), at(50, "url:other.example")];
  expect(spendCapsOf([usd(500), aisle, other], shop, ctx)).toEqual([{ scope: aisle, max: 50 }, { scope: usd(500), max: 500 }]);
  expect(spendCapsOf([usd(500), shop, other], aisle, ctx)).toEqual([{ scope: shop, max: 50 }, { scope: usd(500), max: 500 }]);
  expect(spendCapsOf([usd(500)], "mandate:work:admin?work_ref=github:acme/repo", ctx)).toBeNull();
});
