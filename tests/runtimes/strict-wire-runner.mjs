/**
 * Evaluator for `vectors/strict-wire-v1.json`. The suite is imported here, not passed in, so every
 * runtime that bundles or imports the golden vector runner also runs it (zero node:* imports).
 */

import suite from "../../vectors/strict-wire-v1.json" with { type: "json" };

async function evaluate(mandate, c) {
  switch (c.kind) {
    case "offline":
      return mandate.verifyOfflineProof(c.proof, c.options);
    case "http":
      return mandate.verifyHttpRequest(c.request, c.options);
    case "legacy":
      return mandate.verifyAttestationBundle(c.bundle);
    case "stamp": {
      const res = await mandate.verifyMandateStamp(c.stamp, c.jwks);
      return res.verified ? { ok: true } : { ok: false, code: res.reason };
    }
    default:
      throw new Error(`unknown strict-wire case kind: ${c.kind}`);
  }
}

export async function runStrictWireVectors(mandate) {
  const results = [];
  for (const c of suite.cases) {
    if (c.kind === "replay") {
      const store = mandate.createMemoryReplayStore({ maxEntries: c.maxEntries });
      const got = c.steps.map((s) => store.consume(s.jti, s.expiresAt, s.now));
      const ok = got.every((value, i) => value === c.steps[i].expect);
      results.push({ suite: "strict-wire-v1", id: c.id, ok, detail: ok ? "pass" : `got ${JSON.stringify(got)}` });
      continue;
    }
    const res = await evaluate(mandate, c);
    const ok = res.ok === c.expect.ok && (c.expect.ok || res.code === c.expect.code);
    const got = JSON.stringify({ ok: res.ok, code: res.code, detail: res.detail });
    results.push({ suite: "strict-wire-v1", id: c.id, ok, detail: ok ? "pass" : `got ${got}, expected ${JSON.stringify(c.expect)}` });
  }
  if (results.length === 0) {
    results.push({ suite: "strict-wire-v1", id: "suite", ok: false, detail: "no cases loaded" });
  }
  return results;
}
