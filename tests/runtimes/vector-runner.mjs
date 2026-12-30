/**
 * Pure ES2022 + WebCrypto golden vector conformance evaluator.
 * Shared across Node.js >= 20, Bun, and Cloudflare workerd (zero node:* imports).
 */

import { runStrictWireVectors } from "./strict-wire-runner.mjs";

export async function runGoldenVectors(mandate, suites) {
  const results = [];

  for (const c of suites.offline.cases) {
    const res = await mandate.verifyOfflineProof(c.proof, c.options);
    const ok =
      res.ok === c.expect.ok &&
      (c.expect.ok ? res.depth === c.expect.depth : res.code === c.expect.code);
    results.push({
      suite: "offline-v1",
      id: c.id,
      ok,
      detail: ok ? "pass" : `got ${JSON.stringify(res)}, expected ${JSON.stringify(c.expect)}`,
    });
  }

  for (const c of suites.narrows.cases) {
    const ctx = c.useCustomRegistry ? { registry: suites.narrows.registry } : {};
    const got = mandate.narrows(c.parents, c.child, ctx);
    let ok = got === c.expect;
    let detail = ok ? "pass" : `narrows got ${got}, expected ${c.expect}`;
    if (ok && c.expectCovering !== undefined) {
      const cov = mandate.coveringScope(c.parents, c.child, ctx);
      const covRev = mandate.coveringScope([...c.parents].reverse(), c.child, ctx);
      ok = cov === c.expectCovering && covRev === c.expectCovering;
      if (!ok) detail = `coveringScope got ${cov} / ${covRev}, expected ${c.expectCovering}`;
    }
    results.push({ suite: "narrows-v1", id: c.id, ok, detail });
  }

  for (const c of suites.stamp.cases) {
    const res = await mandate.verifyMandateStamp(c.stamp, c.jwks, c.options);
    const ok =
      res.verified === c.expect.verified &&
      (c.expect.verified ? true : res.reason === c.expect.reason);
    results.push({
      suite: "stamp-v1",
      id: c.id,
      ok,
      detail: ok ? "pass" : `got ${JSON.stringify(res)}, expected ${JSON.stringify(c.expect)}`,
    });
  }

  for (const c of suites.legacy.cases) {
    const res = await mandate.verifyAttestationBundle(c.bundle);
    const ok = res.ok === c.expect.ok && (c.expect.ok ? true : res.code === c.expect.code);
    results.push({
      suite: "legacy-attestation-v1",
      id: c.id,
      ok,
      detail: ok ? "pass" : `got ${JSON.stringify(res)}, expected ${JSON.stringify(c.expect)}`,
    });
  }

  if (suites.httpPop) {
    for (const c of suites.httpPop.cases) {
      const opts = { ...c.options };
      if (typeof opts.requiredCustomScope === "string") {
        const fixedScope = opts.requiredCustomScope;
        delete opts.requiredCustomScope;
        opts.scopeMapper = () => fixedScope;
      }
      if (c.useReplayStore) {
        const store = mandate.createMemoryReplayStore();
        const first = await mandate.verifyHttpRequest(c.request, { ...opts, replayStore: store });
        const second = await mandate.verifyHttpRequest(c.request, { ...opts, replayStore: store });
        const ok = first.ok === true && second.ok === false && second.code === c.expect.code;
        results.push({
          suite: "http-pop",
          id: c.id,
          ok,
          detail: ok ? "pass" : `first=${JSON.stringify(first)}, second=${JSON.stringify(second)}`,
        });
        continue;
      }
      const res = await mandate.verifyHttpRequest(c.request, opts);
      const ok =
        res.ok === c.expect.ok &&
        (c.expect.ok ? res.depth === c.expect.depth : res.code === c.expect.code);
      results.push({
        suite: "http-pop",
        id: c.id,
        ok,
        detail: ok ? "pass" : `got ${JSON.stringify(res)}, expected ${JSON.stringify(c.expect)}`,
      });
    }
  }

  // Counted apart from `total`, which covers only the suites the caller passed in.
  const strictWire = await runStrictWireVectors(mandate);
  const failures = [...results, ...strictWire].filter((r) => !r.ok);
  return { total: results.length, passed: results.filter((r) => r.ok).length, strictWire: strictWire.length, failures, results };
}
