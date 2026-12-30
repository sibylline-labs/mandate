import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import * as mandate from "../../packages/core/dist/index.js";
import * as payments from "../../packages/payments/dist/index.js";
import { runCardVectors } from "./card-vector-runner.mjs";
import { runGoldenVectors } from "./vector-runner.mjs";

const load = (name: string) => JSON.parse(readFileSync(`vectors/${name}`, "utf8")) as unknown;

describe("golden vectors (Bun runtime)", () => {
  // admits: integration: executes 100% of positive and negative language-agnostic JSON golden vectors in Bun against the compiled ESM dist build.
  test("passes 100% of offline-v1, narrows-v1, stamp-v1, legacy-attestation-v1, http-pop, and strict-wire-v1 vectors", async () => {
    const summary = await runGoldenVectors(mandate, {
      offline: load("offline-v1.json"),
      narrows: load("narrows-v1.json"),
      stamp: load("stamp-v1.json"),
      legacy: load("legacy-attestation-v1.json"),
      httpPop: load("http-pop.json"),
    });
    expect(summary.failures).toEqual([]);
    expect(summary.total).toBe(72);
    expect(summary.passed).toBe(summary.total);
    expect(summary.strictWire).toBe(31);
  });

  // admits: integration: executes every JIT card decision and signed-receipt vector in Bun against the compiled payments build.
  test("passes 100% of card-jit-v1 vectors", async () => {
    const summary = await runCardVectors(payments, load("card-jit-v1.json"));
    expect(summary.failures).toEqual([]);
    expect(summary.total).toBe(23);
  });
});
