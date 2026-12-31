import { describe, expect, test } from "bun:test";
import {
  coveringScope,
  describeMandateScope,
  narrows,
  narrowsAll,
  type MandateRegistry,
} from "../packages/core/src/core/scope/index.js";

const TEST_REGISTRY: MandateRegistry = {
  "pay:transfer": {
    params: {
      amount: { type: "int", required: true, min: 0, max: 1_000_000 },
      currency: { type: "enum", required: true, values: ["USD", "EUR"] },
      window: { type: "timestamp", required: false },
      rails: { type: "set", required: false, values: ["ach", "sepa", "wire"] },
      tier: { type: "level", required: false, values: ["low", "medium", "high"] },
      target: { type: "ref", required: false },
    },
    role_eligible: false,
    enforcement_locus: "server",
    move_grace: null,
    internal: false,
    defaults: {},
    template: "Transfer up to {amount} {currency}",
  },
};

describe("narrows() 6-type lattice and describeMandateScope", () => {
  // admits: algorithmic: verifies all 6 lattice types (int, timestamp, set, level, enum, ref) allow narrowing and reject every widening direction.
  test("narrows enforces all 6 parameter lattice orders and rejects widening on each", () => {
    const parent = [
      "mandate:pay:transfer?amount=500&currency=USD&rails=ach,wire&target=url:bank.example/v1&tier=medium&window=2026-01-01T00:00:00Z/2026-12-31T23:59:59Z",
    ];
    const narrowed =
      "mandate:pay:transfer?amount=250&currency=USD&rails=ach&target=url:bank.example/v1/ach&tier=low&window=2026-06-01T00:00:00Z/2026-06-30T23:59:59Z";
    expect(narrows(parent, narrowed, { registry: TEST_REGISTRY })).toBe(true);

    // Widened int
    expect(narrows(parent, narrowed.replace("amount=250", "amount=501"), { registry: TEST_REGISTRY })).toBe(false);
    // Different enum
    expect(narrows(parent, narrowed.replace("currency=USD", "currency=EUR"), { registry: TEST_REGISTRY })).toBe(false);
    // Widened set
    expect(narrows(parent, narrowed.replace("rails=ach", "rails=ach,sepa"), { registry: TEST_REGISTRY })).toBe(false);
    // Widened level
    expect(narrows(parent, narrowed.replace("tier=low", "tier=high"), { registry: TEST_REGISTRY })).toBe(false);
    // Widened timestamp
    expect(
      narrows(parent, narrowed.replace("2026-06-30T23:59:59Z", "2027-01-01T00:00:00Z"), { registry: TEST_REGISTRY }),
    ).toBe(false);
    // Widened ref
    expect(
      narrows(parent, narrowed.replace("target=url:bank.example/v1/ach", "target=url:bank.example/v2"), {
        registry: TEST_REGISTRY,
      }),
    ).toBe(false);
    // Non-canonical unsorted params fail closed
    expect(narrows(parent, "mandate:pay:transfer?currency=USD&amount=100", { registry: TEST_REGISTRY })).toBe(false);
    // Empty child bundle fails closed (never vacuously true)
    expect(narrowsAll(parent, [], { registry: TEST_REGISTRY })).toBe(false);
  });

  // admits: algorithmic: ordering-independent all-scope scan prevents first-match bypass and returns deterministic lexicographic minimum.
  test("coveringScope scans all parent scopes without merging and returns the least covering literal regardless of order", () => {
    const p1 = "mandate:pay:transfer?amount=500&currency=USD&tier=medium";
    const p2 = "mandate:pay:transfer?amount=200&currency=USD&tier=high";
    const child = "mandate:pay:transfer?amount=150&currency=USD&tier=medium";

    // Both p1 and p2 cover child; least in code-point order is p2 ("amount=200" < "amount=500")
    expect(coveringScope([p1, p2], child, { registry: TEST_REGISTRY })).toBe(p2);
    expect(coveringScope([p2, p1], child, { registry: TEST_REGISTRY })).toBe(p2);

    // No cross-scope param merging: amount=300 & tier=high is covered by neither p1 (tier=medium) nor p2 (amount=200)
    expect(narrows([p1, p2], "mandate:pay:transfer?amount=300&currency=USD&tier=high", { registry: TEST_REGISTRY })).toBe(false);
  });

  // admits: algorithmic: decoding once per scope pair is quadratic and missed the 10 ms card budget; pull request runs only print latency, and no type or lint sees a call count.
  test("narrowsAll decodes each scope once, however many pairs it compares", () => {
    let decodes = 0;
    const registry = new Proxy(TEST_REGISTRY, {
      get(target, verb, receiver) {
        decodes += 1;
        return Reflect.get(target, verb, receiver);
      },
    });
    const scopes = Array.from({ length: 16 }, (_, i) => `mandate:pay:transfer?amount=${100 + i}&currency=USD`);
    expect(narrowsAll(scopes, scopes, { registry })).toBe(true);
    expect(decodes).toBe(32);
  });

  // admits: algorithmic: role@N delegation expands only to monotone role-eligible verbs bounded by work_ref containment, across mandate: and sr:us:mandate: schemes.
  test("role:tpm@2 covers gate:skip and gate:waive_evidence (and role:tpm@1) with dual-scheme interoperability", () => {
    const parent = ["sr:us:mandate:role:tpm@2?work_ref=github:acme/repo"];
    expect(narrows(parent, "mandate:gate:skip?gate=plan-review&work_ref=github:acme/repo/pull/7")).toBe(true);
    expect(narrows(parent, "mandate:gate:waive_evidence?requirement=e2e&work_ref=github:acme/repo")).toBe(true);
    expect(narrows(parent, "mandate:role:tpm@1?work_ref=github:acme/repo/pull/7")).toBe(true);
    // Version 3 verb not granted by @2
    expect(narrows(parent, "mandate:gate:lower_impact?impact=U1&work_ref=github:acme/repo")).toBe(false);
    // Role escalation @2 -> @3 rejected
    expect(narrows(parent, "mandate:role:tpm@3?work_ref=github:acme/repo")).toBe(false);
    // Direct-root-only / non-role-eligible verb rejected
    expect(narrows(parent, "mandate:door:signoff?door=merge&work_ref=github:acme/repo")).toBe(false);
  });

  // admits: algorithmic: human ceremony rendering never hides optional signed parameters outside the verb template.
  test("describeMandateScope renders template placeholders and appends extra optional params", () => {
    expect(
      describeMandateScope("mandate:pay:transfer?amount=250&currency=USD&tier=low", { registry: TEST_REGISTRY }),
    ).toBe("Transfer up to 250 USD (tier=low)");
    expect(describeMandateScope("mandate:role:tpm@2?work_ref=github:acme/repo")).toBe(
      "Act as TPM (role version 2) on github:acme/repo",
    );
    expect(describeMandateScope("mandate:unknown:verb")).toBeNull();
  });
});
