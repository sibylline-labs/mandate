/**
 * Conformance evaluator for `vectors/card-jit-v1.json`, shared by Bun, Node.js, and workerd
 * (zero node:* imports). `prior` requests are authorized first; `revoked` then revokes the root.
 * `createHolds(caseId)` supplies each case's hold store, which may answer asynchronously.
 */

export async function runCardVectors(payments, suite, createHolds = () => payments.createMemorySpendHoldStore()) {
  const results = [];
  const record = (id, ok, got) => results.push({ id, ok, detail: ok ? "pass" : `got ${JSON.stringify(got)}` });
  const { now, expectedRpId, expectedOrigin } = suite.options;
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);

  for (const c of suite.cases) {
    const holds = createHolds(c.id);
    let rootId = null;
    const authorizer = payments.createCardAuthorizer({
      expectedRpId,
      expectedOrigin,
      now: () => now,
      holds: {
        reserve: (request) => {
          rootId = request.rootId;
          return holds.reserve(request);
        },
      },
      receiptKey: { kid: "receipt-vectors", privateKey: pair.privateKey },
    });
    const authorize = (request) =>
      authorizer.authorize({ request, proof: c.proof, enrolledPasskeys: suite.enrolledPasskeys });

    let priorOk = true;
    for (const request of c.prior ?? []) priorOk &&= (await authorize(request)).approved;
    if (c.revoked) {
      const verified = await payments.verifyCardAuthorization(
        { request: c.request, proof: c.proof, enrolledPasskeys: suite.enrolledPasskeys },
        { expectedRpId, expectedOrigin, now: () => now },
      );
      if (verified.ok) await holds.revokeRoot(verified.rootId);
    }
    rootId = null;
    const got = await authorize(c.request);

    const { statement, replayed, ...expected } = c.expect;
    let ok = priorOk && Object.entries(expected).every(([key, value]) => got[key] === value);
    ok &&= got.approved === (got.hold !== null) && (!got.approved || rootId !== null);
    if (replayed !== undefined) ok &&= got.hold?.replayed === replayed;
    if (statement !== undefined) ok &&= got.statement === statement;
    if (got.receipt === null) {
      ok &&= got.code === "invalid_authorization_request" || got.code === "unsupported_transaction";
    } else {
      const receipt = await payments.verifyCardReceipt(got.receipt, pair.publicKey);
      ok &&= receipt.ok && receipt.receipt.code === got.code && receipt.receipt.statement === got.statement;
    }
    record(c.id, ok, got);
  }

  for (const c of suite.receipts) {
    const got = await payments.verifyCardReceipt(c.jws, suite.receiptPublicKey);
    const ok = got.ok === c.expect.ok && (got.ok ? got.receipt.statement === c.expect.statement : got.code === c.expect.code);
    record(c.id, ok, got);
  }

  return { total: results.length, failures: results.filter((r) => !r.ok) };
}
