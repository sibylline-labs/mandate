import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import * as mandate from "../../packages/core/dist/index.js";
import { runGoldenVectors } from "./vector-runner.mjs";

const load = (name) => JSON.parse(readFileSync(`vectors/${name}`, "utf8"));

// admits: boundary-io: executes 100% of positive and negative golden vectors in native Node.js >= 20 directly against compiled packages/core/dist/index.js.
test("golden vectors pass 100% in Node.js runtime", async () => {
  const summary = await runGoldenVectors(mandate, {
    offline: load("offline-v1.json"),
    narrows: load("narrows-v1.json"),
    stamp: load("stamp-v1.json"),
    legacy: load("legacy-attestation-v1.json"),
    httpPop: load("http-pop.json"),
  });
  assert.deepEqual(summary.failures, []);
  assert.equal(summary.total, 72);
  assert.equal(summary.passed, summary.total);
});
