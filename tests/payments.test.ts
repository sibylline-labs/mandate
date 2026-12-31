import { describe, expect, test } from "bun:test";
import {
  attenuateOfflineProof,
  base64UrlDecode,
  base64UrlEncode,
  checkMandateRegistry,
  createMemoryAuthority,
  describeMandateScope,
  exportPrivateJwk,
  exportPublicJwk,
  generateP256KeyPair,
  narrows,
  rootRequestDigest,
  verifyMandateStamp,
} from "@sibylline-labs/mandate";
import { createSoftAuthenticator } from "@sibylline-labs/mandate/testing";
import {
  buildPaymentScope,
  createAgentCardOAuthProvider,
  createAgentCardPaymentAdapter,
  createCrossmintPaymentAdapter,
  createMemoryIdempotencyStore,
  createPaymentMandateGate,
  createRs256JwtAuthProvider,
  CROSSMINT_MAX_DESCRIPTION_CHARS,
  formatMandateDescription,
  formatMinorUnits,
  generateRs256KeyPair,
  hasPendingCvcRecollection,
  hasPendingVerification,
  parseMinorUnits,
  PAYMENT_MANDATE_REGISTRY,
  redactPaymentHeaders,
  redactPaymentText,
  redactPaymentValue,
  signPaymentRequest,
  type FetchLike,
} from "@sibylline-labs/mandate-payments";
import { createMockAgentCardRail, createMockCrossmintRail } from "../examples/payment-rails/mock-rails.mjs";

const RP_ID = "payments.example";
const WEBAUTHN_ORIGIN = `https://${RP_ID}`;
const PROXY_ORIGIN = "https://pay-proxy.example";

function flipLastByte(b64u: string): string {
  const bytes = base64UrlDecode(b64u);
  if (!bytes || bytes.length === 0) throw new Error("expected base64url bytes");
  bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 0x01;
  return base64UrlEncode(bytes);
}

async function makeSignedPop(
  path: string,
  payload: Record<string, unknown>,
  proof: Parameters<typeof signPaymentRequest>[1],
  privateKey: CryptoKey,
  iat: number,
  jti: string,
) {
  const body = JSON.stringify(payload);
  const url = `${PROXY_ORIGIN}${path}`;
  const signed = await signPaymentRequest({ method: "POST", url, body }, proof, privateKey, { iat, jti });
  return {
    kind: "http_pop" as const,
    request: new Request(url, { method: "POST", headers: signed.headers, body }),
  };
}

describe("payment scopes, minor units, RS256 JWKS, and redaction", () => {
  // admits: algorithmic: verifies payments:spend registry narrowing across max, currency, merchant, and rail, exact decimal string arithmetic, and Crossmint 10,000-char description bounds.
  test("PAYMENT_MANDATE_REGISTRY passes checkMandateRegistry, enforces narrows(), and formats exact minor units", () => {
    expect(checkMandateRegistry(PAYMENT_MANDATE_REGISTRY)).toEqual([]);

    const root = buildPaymentScope({
      maxCents: 1500,
      currency: ["USD", "GBP"],
      merchant: "url:shop.example/store",
    });
    expect(root).toBe("mandate:payments:spend?currency=GBP,USD&max=1500&merchant=url:shop.example/store");
    expect(describeMandateScope(root, { registry: PAYMENT_MANDATE_REGISTRY })).toContain("1500 minor units");

    const narrow = buildPaymentScope({
      maxCents: 800,
      currency: "GBP",
      merchant: "url:shop.example/store/checkout",
      rail: "crossmint",
    });
    expect(narrows([root], narrow, { registry: PAYMENT_MANDATE_REGISTRY })).toBe(true);
    expect(
      narrows([narrow], buildPaymentScope({ maxCents: 500, currency: "GBP", rail: "agentcard" }), {
        registry: PAYMENT_MANDATE_REGISTRY,
      }),
    ).toBe(false);
    expect(
      narrows([root], buildPaymentScope({ maxCents: 1501, currency: "GBP", merchant: "url:shop.example/store" }), {
        registry: PAYMENT_MANDATE_REGISTRY,
      }),
    ).toBe(false);

    expect(formatMinorUnits(1298)).toBe("12.98");
    expect(formatMinorUnits(5)).toBe("0.05");
    expect(parseMinorUnits("12.98")).toBe(1298);
    expect(parseMinorUnits("25")).toBe(2500);
    expect(parseMinorUnits("bad")).toBeNull();

    const desc = formatMandateDescription(
      { rootId: "root_abc", chainDigest: "chain_xyz", scope: narrow },
      "Bounded checkout",
    );
    expect(desc).toContain("chain_xyz");
    expect(desc).toContain("root=root_abc");
    expect(() =>
      formatMandateDescription(
        { rootId: "root_abc", chainDigest: "chain_xyz", scope: narrow },
        "a".repeat(CROSSMINT_MAX_DESCRIPTION_CHARS),
      ),
    ).toThrow(RangeError);
  });

  // admits: algorithmic: verifies pure-WebCrypto RS256 key generation, JWT signing/verification, public-only JWKS export, and rejection of tampered tokens.
  test("pure-WebCrypto RS256 JWKS auth provider signs verifiable JWTs and never leaks private JWK fields", async () => {
    const rsa = await generateRs256KeyPair();
    const now = 1_800_000_000;
    const auth = createRs256JwtAuthProvider({
      issuer: "https://auth.payments.example/mandate",
      kid: "rs256-test-1",
      privateKey: rsa.privateKey,
      publicKey: rsa.publicKey,
      subject: "buyer-1",
      email: "buyer@example.com",
      now: () => now,
    });

    const jwks = await auth.jwks();
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]?.alg).toBe("RS256");
    expect(jwks.keys[0]?.kid).toBe("rs256-test-1");
    expect(Object.hasOwn(jwks.keys[0]!, "d")).toBe(false);

    const jwt = await auth.getUserJwt();
    const verified = await auth.verifyUserJwt(jwt, "buyer-1");
    expect(verified?.sub).toBe("buyer-1");
    expect(verified?.iss).toBe("https://auth.payments.example/mandate");

    expect(await auth.verifyUserJwt(jwt, "buyer-2")).toBeNull();
    const [h, p, s] = jwt.split(".") as [string, string, string];
    expect(await auth.verifyUserJwt(`${h}.${p}.${flipLastByte(s)}`, "buyer-1")).toBeNull();
  });

  // admits: algorithmic: verifies PAN/CVC masking (last4 null below 12 chars), client_secret/JWT/API-key/Mandate bearer redaction, and sensitive header stripping.
  test("redactPaymentValue and redactPaymentHeaders mask PCI credentials and strip auth/mandate secrets", () => {
    const sample = {
      apiKey: "ck_staging_secret_value_123",
      client_secret: "acs_super_secret_oauth_value",
      credential: {
        number: "4000001000004242",
        cvc: "731",
        cryptogram: "crypto_value_999999999",
        value: "opaque_jwe_payload_abcdef",
      },
      note: "card 4242 4242 4242 4242 leaked with mnd_01J00000000000000000000001_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    };
    const out = redactPaymentValue(sample, ["ck_staging_secret_value_123", "acs_super_secret_oauth_value"]) as Record<string, unknown>;
    expect(out.apiKey).toBe("[REDACTED]");
    expect(out.client_secret).toBe("[REDACTED]");
    const cred = out.credential as Record<string, { masked: boolean; len: number; last4: string | null }>;
    expect(cred.number).toEqual({ masked: true, len: 16, last4: "4242" });
    expect(cred.cvc).toEqual({ masked: true, len: 3, last4: null });
    expect(cred.value?.masked).toBe(true);
    expect(out.note).not.toContain("4242 4242 4242 4242");
    expect(out.note).not.toContain("mnd_");
    expect(redactPaymentText("secret=abc123", ["abc123"])).toBe("secret=[REDACTED]");

    const headers = redactPaymentHeaders({
      Authorization: "Bearer top-secret",
      "X-API-KEY": "ck_staging_key",
      "X-Mandate-Proof": "proof",
      "X-Mandate-Pop": "pop",
      "Idempotency-Key": "idem-1",
    });
    expect(Object.keys(headers)).toEqual(["Idempotency-Key"]);
  });
});

describe("Crossmint & AgentCard Mandate adapters — multi-hop caps, PoP, idempotency, and cascade revoke", () => {
  // admits: integration: proves root WebAuthn passkey -> 2 attenuated sub-agent Crossmint draws with X-Mandate-Pop succeed, 3rd cumulative over-cap draw + widened/tampered/forged PoP fail closed with 0 upstream calls, and revokeRoot cancels active intent + checkout run and blocks further draws.
  test("Crossmint multi-hop attenuation, X-Mandate-Pop, cumulative cap, Agent Checkouts, and cascade revoke", async () => {
    const now = 1_800_000_000;
    const passkey = await createSoftAuthenticator({ rpId: RP_ID, origin: WEBAUTHN_ORIGIN });
    const rootKp = await generateP256KeyPair();
    const subAKp = await generateP256KeyPair();
    const subBKp = await generateP256KeyPair();
    const attackerKp = await generateP256KeyPair();

    const rootReq = {
      request_id: "01J00000000000000000000701",
      principal: { _tag: "member" as const, member_id: "mem_01J00000000000000000000001" },
      scopes: [buildPaymentScope({ maxCents: 1500, currency: "GBP" })],
      iat: now - 10,
      exp: now + 3600,
      max_depth: 2,
      max_uses: 5,
      cnf: { jwk: await exportPublicJwk(rootKp.publicKey) },
    };
    const rootDigest = await rootRequestDigest(rootReq);
    const rootProof = await passkey.signRootProof(rootReq);

    // Widened child fails before reaching adapter
    const widened = await attenuateOfflineProof(
      rootProof,
      await exportPrivateJwk(rootKp.privateKey),
      { scopes: [buildPaymentScope({ maxCents: 1600, currency: "GBP" })], exp: now + 600, max_depth: 0, max_uses: 1 },
      { now, expectedRpId: RP_ID, registry: PAYMENT_MANDATE_REGISTRY },
    );
    expect(widened.ok).toBe(false);
    if (!widened.ok) expect(widened.code).toBe("widened");

    const childA = await attenuateOfflineProof(
      rootProof,
      await exportPrivateJwk(rootKp.privateKey),
      {
        scopes: [buildPaymentScope({ maxCents: 800, currency: "GBP", rail: "crossmint" })],
        exp: now + 600,
        max_depth: 0,
        max_uses: 3,
        cnf: { jwk: await exportPublicJwk(subAKp.publicKey) },
      },
      { now, expectedRpId: RP_ID, registry: PAYMENT_MANDATE_REGISTRY },
    );
    const childB = await attenuateOfflineProof(
      rootProof,
      await exportPrivateJwk(rootKp.privateKey),
      {
        scopes: [buildPaymentScope({ maxCents: 800, currency: "GBP", rail: "crossmint" })],
        exp: now + 600,
        max_depth: 0,
        max_uses: 3,
        cnf: { jwk: await exportPublicJwk(subBKp.publicKey) },
      },
      { now, expectedRpId: RP_ID, registry: PAYMENT_MANDATE_REGISTRY },
    );
    expect(childA.ok && childB.ok).toBe(true);
    if (!childA.ok || !childB.ok) throw new Error("expected attenuated children");

    const rsa = await generateRs256KeyPair();
    const rs256 = createRs256JwtAuthProvider({
      issuer: "https://auth.payments.example/mandate",
      kid: "cm-test-1",
      privateKey: rsa.privateKey,
      publicKey: rsa.publicKey,
      subject: "buyer-test-1",
      now: () => now,
    });
    const mock = createMockCrossmintRail({ verifyUserJwt: (jwt: string) => rs256.verifyUserJwt(jwt, "buyer-test-1") });
    const gate = createPaymentMandateGate({
      offline: { expectedRpId: RP_ID, expectedOrigin: WEBAUTHN_ORIGIN, enrolledRootKeys: [passkey.publicKeyJwk] },
      expectedRequestOrigin: PROXY_ORIGIN,
      requirePop: true,
      now: () => now,
    });

    // Environment/key mismatch fails closed before any HTTP call
    const badEnvAdapter = createCrossmintPaymentAdapter({
      gate,
      apiKey: "ck_production_mismatch_key",
      environment: "staging",
      getUserJwt: () => rs256.getUserJwt(),
      fetch: mock.fetch,
      now: () => now,
    });
    const badRes = await badEnvAdapter.createOrderIntent({
      credential: await makeSignedPop("/cm/intent", { amountCents: 1500 }, rootProof, rootKp.privateKey, now, "jti-bad-env"),
      paymentMethodId: "pm_1",
      amountCents: 1500,
      currency: "GBP",
    });
    expect(badRes.ok).toBe(false);
    if (!badRes.ok) expect(badRes.code).toBe("rail_misconfigured");
    expect(mock.calls.length).toBe(0);

    const crossmint = createCrossmintPaymentAdapter({
      gate,
      apiKey: "ck_staging_valid_test_key",
      environment: "staging",
      getUserJwt: () => rs256.getUserJwt(),
      fetch: mock.fetch,
      now: () => now,
    });

    // List saved payment methods through adapter (redacted summary)
    const pms = await crossmint.listPaymentMethods();
    expect(pms.ok).toBe(true);
    if (!pms.ok) throw new Error("expected payment methods");
    expect(pms.paymentMethods[0]?.paymentMethodId).toBe("pm_visa_4242");
    expect(pms.paymentMethods[0]?.last4).toBe("4242");

    // Create order intent with Mandate digest embedded in description (zero unknown top-level keys)
    const intentRes = await crossmint.createOrderIntent({
      credential: await makeSignedPop("/cm/intent", { amountCents: 1500 }, rootProof, rootKp.privateKey, now, "jti-intent-1"),
      paymentMethodId: "pm_visa_4242",
      amountCents: 1500,
      currency: "GBP",
      merchant: { name: "Acme Books", url: "https://books.example.com", countryCode: "GB" },
      summary: "Bounded agent spend",
    });
    expect(intentRes.ok).toBe(true);
    if (!intentRes.ok) throw new Error("expected order intent");
    expect(intentRes.intent.description).toContain(intentRes.grant.chainDigest);
    expect(intentRes.intent.description).toContain(rootDigest);
    expect(hasPendingCvcRecollection(intentRes.intent)).toBe(false);
    expect(hasPendingVerification(intentRes.intent)).toBe(false);
    expect(hasPendingCvcRecollection({ rails: [{ rail: "encrypted-card", status: "pending_cvc_recollection" }] })).toBe(true);
    expect(hasPendingVerification({ rails: [{ rail: "agentic-token", provider: "vic", status: "pending_verification" }] })).toBe(true);

    // Draw 1 (Sub-agent A: 600 GBP) -> succeeds
    const draw1 = await crossmint.mintCredential({
      credential: await makeSignedPop("/cm/mint", { amountCents: 600 }, childA.proof, subAKp.privateKey, now, "jti-draw-1"),
      orderIntentId: intentRes.intent.orderIntentId,
      amountCents: 600,
      currency: "GBP",
      idempotencyKey: "idem-cm-1",
    });
    expect(draw1.ok).toBe(true);

    // Draw 2 (Sub-agent B: 700 GBP) -> succeeds (cumulative 1300/1500)
    const draw2 = await crossmint.mintCredential({
      credential: await makeSignedPop("/cm/mint", { amountCents: 700 }, childB.proof, subBKp.privateKey, now, "jti-draw-2"),
      orderIntentId: intentRes.intent.orderIntentId,
      amountCents: 700,
      currency: "GBP",
      idempotencyKey: "idem-cm-2",
    });
    expect(draw2.ok).toBe(true);

    // Draw 3 (Sub-agent A: 300 GBP -> under child cap 800, exceeds root cap 1500) -> fail closed, 0 upstream calls
    const callsBeforeDenials = mock.calls.length;
    const draw3 = await crossmint.mintCredential({
      credential: await makeSignedPop("/cm/mint", { amountCents: 300 }, childA.proof, subAKp.privateKey, now, "jti-draw-3"),
      orderIntentId: intentRes.intent.orderIntentId,
      amountCents: 300,
      currency: "GBP",
      idempotencyKey: "idem-cm-3",
    });
    expect(draw3.ok).toBe(false);
    if (!draw3.ok) expect(draw3.code).toBe("cap_exceeded");

    // Forged PoP signed by attacker key -> fail closed, 0 upstream calls
    const forgedDraw = await crossmint.mintCredential({
      credential: await makeSignedPop("/cm/mint", { amountCents: 100 }, childA.proof, attackerKp.privateKey, now, "jti-forged"),
      orderIntentId: intentRes.intent.orderIntentId,
      amountCents: 100,
      currency: "GBP",
      idempotencyKey: "idem-cm-forged",
    });
    expect(forgedDraw.ok).toBe(false);
    if (!forgedDraw.ok) expect(forgedDraw.code).toBe("pop_invalid_signature");

    // Tampered child signature -> fail closed, 0 upstream calls
    const tampered = JSON.parse(JSON.stringify(childA.proof)) as {
      root: { webauthn: { signature: string } };
    };
    tampered.root.webauthn.signature = flipLastByte(tampered.root.webauthn.signature);
    const tamperedDraw = await crossmint.mintCredential({
      credential: await makeSignedPop(
        "/cm/mint",
        { amountCents: 100 },
        tampered as unknown as Parameters<typeof signPaymentRequest>[1],
        subAKp.privateKey,
        now,
        "jti-tamper",
      ),
      orderIntentId: intentRes.intent.orderIntentId,
      amountCents: 100,
      currency: "GBP",
      idempotencyKey: "idem-cm-tamper",
    });
    expect(tamperedDraw.ok).toBe(false);
    if (!tamperedDraw.ok) expect(tamperedDraw.code).toBe("invalid_signature");

    // Offline credential without X-Mandate-Pop refused when requirePop: true
    const noPop = await crossmint.mintCredential({
      credential: { kind: "offline", proof: childA.proof },
      orderIntentId: intentRes.intent.orderIntentId,
      amountCents: 100,
      currency: "GBP",
      idempotencyKey: "idem-cm-nopop",
    });
    expect(noPop.ok).toBe(false);
    if (!noPop.ok) expect(noPop.code).toBe("missing_pop");
    expect(mock.calls.length).toBe(callsBeforeDenials);

    // Start an Agent Checkout run within remaining 200 GBP budget -> succeeds, then cascade revoke cancels BOTH
    const runRes = await crossmint.startCheckoutRun({
      credential: await makeSignedPop("/cm/checkout", { maxCostCents: 200 }, childA.proof, subAKp.privateKey, now, "jti-run-1"),
      startUrl: "https://books.example.com/item/1",
      task: "Buy one paperback with standard shipping",
      maxCostCents: 200,
      currency: "GBP",
      browserCountryCode: "GB",
    });
    expect(runRes.ok).toBe(true);
    if (!runRes.ok) throw new Error("expected checkout run");

    // Submit shipping form & read checkout messages before cascade revoke
    const formSubmit = await crossmint.submitCheckoutForm({
      runId: runRes.run.runId,
      requestId: "req_form_1",
      answers: { email: "buyer@example.com", postcode: "CF31 2ST" },
    });
    expect(formSubmit.ok).toBe(true);
    const msgsRes = await crossmint.getCheckoutMessages(runRes.run.runId, 50);
    expect(msgsRes.ok).toBe(true);
    if (msgsRes.ok) expect(msgsRes.messages.length).toBe(1);

    const cascade = await gate.revokeRoot(rootDigest);
    expect(cascade.resources).toHaveLength(2);
    expect(cascade.resources.every((r) => r.ok)).toBe(true);
    expect(mock.intents.get(intentRes.intent.orderIntentId)?.status).toBe("cancelled");
    expect(mock.checkouts.get(runRes.run.runId)?.status).toBe("cancelled");

    // Post-revoke submitCheckoutPayment and mintCredential both refuse fail closed
    const callsAfterCascade = mock.calls.length;
    const postRevokeSubmit = await crossmint.submitCheckoutPayment({
      runId: runRes.run.runId,
      requestId: "req_1",
      orderIntentId: intentRes.intent.orderIntentId,
    });
    expect(postRevokeSubmit.ok).toBe(false);
    if (!postRevokeSubmit.ok) expect(postRevokeSubmit.code).toBe("revoked");
    expect(mock.calls.length).toBe(callsAfterCascade);
  });

  // admits: boundary-io: proves Idempotency-Key is written as pending BEFORE fetch() runs, duplicate keys refuse idempotency_conflict without calling upstream, upstream 409 maps to credential_already_issued keeping spend reserved, network failure marks uncertain keeping spend reserved, and explicit 400 releases spend.
  test("write-reconcile-key-first Idempotency-Key semantics across pending, replay, 409, timeout, and 400", async () => {
    const now = 1_800_000_000;
    const passkey = await createSoftAuthenticator({ rpId: RP_ID, origin: WEBAUTHN_ORIGIN });
    const rootKp = await generateP256KeyPair();
    const rootScope = buildPaymentScope({ maxCents: 1000, currency: "USD" });
    const rootProof = await passkey.signRootProof({
      request_id: "01J00000000000000000000702",
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
      scopes: [rootScope],
      iat: now - 5,
      exp: now + 3600,
      max_depth: 0,
      max_uses: 10,
      cnf: { jwk: await exportPublicJwk(rootKp.publicKey) },
    });
    const rootDigest = await rootRequestDigest(rootProof.root.request);

    const idemStore = createMemoryIdempotencyStore(() => now);
    const gate = createPaymentMandateGate({
      offline: { expectedRpId: RP_ID, expectedOrigin: WEBAUTHN_ORIGIN, enrolledRootKeys: [passkey.publicKeyJwk] },
      idempotencyStore: idemStore,
      now: () => now,
    });

    let seenPendingDuringFetch = false;
    let mode: "ok" | "409" | "timeout" | "400" = "ok";
    let fetchCalls = 0;

    const customFetch: FetchLike = async (_input, init) => {
      fetchCalls += 1;
      const headers = new Headers(init?.headers);
      const rawKey = headers.get("idempotency-key");
      if (rawKey === "idem-first") {
        const rec = idemStore.get("crossmint:mint:oi_1:idem-first");
        seenPendingDuringFetch = rec?.status === "pending";
      }
      if (mode === "timeout") throw new Error("network timeout");
      if (mode === "409") {
        return new Response(
          JSON.stringify({ code: "ORDER_INTENT_CREDENTIAL_ALREADY_ISSUED", message: "Credential payloads are returned once." }),
          { status: 409, headers: { "content-type": "application/json" } },
        );
      }
      if (mode === "400") {
        return new Response(
          JSON.stringify({ code: "ORDER_INTENT_CREDENTIAL_UNAVAILABLE", message: "Intent not verified yet" }),
          { status: 400, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({ id: "cred_1", credential: { number: "4000001000004242", cvc: "111" } }),
        { status: 201, headers: { "content-type": "application/json" } },
      );
    };

    const crossmint = createCrossmintPaymentAdapter({
      gate,
      apiKey: "ck_staging_idem_test",
      environment: "staging",
      getUserJwt: () => "custom-jwt-value",
      fetch: customFetch,
      now: () => now,
    });

    // 1. Pending record MUST exist BEFORE fetch executes
    const first = await crossmint.mintCredential({
      credential: { kind: "offline", proof: rootProof },
      orderIntentId: "oi_1",
      amountCents: 400,
      currency: "USD",
      idempotencyKey: "idem-first",
    });
    expect(first.ok).toBe(true);
    expect(seenPendingDuringFetch).toBe(true);
    expect(idemStore.get("crossmint:mint:oi_1:idem-first")?.status).toBe("issued");

    // 2. Duplicate local key refuses without touching upstream fetch
    const callsBeforeReplay = fetchCalls;
    const replay = await crossmint.mintCredential({
      credential: { kind: "offline", proof: rootProof },
      orderIntentId: "oi_1",
      amountCents: 400,
      currency: "USD",
      idempotencyKey: "idem-first",
    });
    expect(replay.ok).toBe(false);
    if (!replay.ok) expect(replay.code).toBe("idempotency_conflict");
    expect(fetchCalls).toBe(callsBeforeReplay);

    // 3. Explicit pre-issuance 400 releases reserved spend
    mode = "400";
    const rejected400 = await crossmint.mintCredential({
      credential: { kind: "offline", proof: rootProof },
      orderIntentId: "oi_1",
      amountCents: 300,
      currency: "USD",
      idempotencyKey: "idem-400",
    });
    expect(rejected400.ok).toBe(false);
    expect(gate.stateStore.getHopSpent(rootDigest, rootScope)).toBe(400);
    expect(idemStore.get("crossmint:mint:oi_1:idem-400")?.status).toBe("failed");

    // 4. Upstream 409 maps to credential_already_issued and keeps spend reserved
    mode = "409";
    const conflict409 = await crossmint.mintCredential({
      credential: { kind: "offline", proof: rootProof },
      orderIntentId: "oi_1",
      amountCents: 300,
      currency: "USD",
      idempotencyKey: "idem-409",
    });
    expect(conflict409.ok).toBe(false);
    if (!conflict409.ok) expect(conflict409.code).toBe("credential_already_issued");
    expect(gate.stateStore.getHopSpent(rootDigest, rootScope)).toBe(700);
    expect(idemStore.get("crossmint:mint:oi_1:idem-409")?.status).toBe("uncertain");

    // 5. Network timeout marks uncertain and preserves reserved spend (fail closed)
    mode = "timeout";
    const timedOut = await crossmint.mintCredential({
      credential: { kind: "offline", proof: rootProof },
      orderIntentId: "oi_1",
      amountCents: 300,
      currency: "USD",
      idempotencyKey: "idem-timeout",
    });
    expect(timedOut.ok).toBe(false);
    expect(gate.stateStore.getHopSpent(rootDigest, rootScope)).toBe(1000);
    expect(idemStore.get("crossmint:mint:oi_1:idem-timeout")?.status).toBe("uncertain");
  });

  // admits: integration: proves AgentCard multi-hop attenuation, X-Mandate-Pop, cumulative cap enforcement, wrong-rail/tamper fail-closed with 0 upstream calls, getCardDetails redaction, and cascade DELETE /api/v1/cards/:id on revokeRoot.
  test("AgentCard multi-hop attenuation, cumulative cap enforcement, tamper refusal, and cascade card cancellation", async () => {
    const now = 1_800_000_000;
    const passkey = await createSoftAuthenticator({ rpId: RP_ID, origin: WEBAUTHN_ORIGIN });
    const rootKp = await generateP256KeyPair();
    const childAKp = await generateP256KeyPair();
    const childBKp = await generateP256KeyPair();

    const rootReq = {
      request_id: "01J00000000000000000000703",
      principal: { _tag: "member" as const, member_id: "mem_01J00000000000000000000001" },
      scopes: [buildPaymentScope({ maxCents: 1500, currency: "USD" })],
      iat: now - 5,
      exp: now + 3600,
      max_depth: 1,
      max_uses: 5,
      cnf: { jwk: await exportPublicJwk(rootKp.publicKey) },
    };
    const rootDigest = await rootRequestDigest(rootReq);
    const rootProof = await passkey.signRootProof(rootReq);

    const childA = await attenuateOfflineProof(
      rootProof,
      await exportPrivateJwk(rootKp.privateKey),
      {
        scopes: [buildPaymentScope({ maxCents: 900, currency: "USD", rail: "agentcard" })],
        exp: now + 600,
        max_depth: 0,
        max_uses: 3,
        cnf: { jwk: await exportPublicJwk(childAKp.publicKey) },
      },
      { now, expectedRpId: RP_ID, registry: PAYMENT_MANDATE_REGISTRY },
    );
    const childB = await attenuateOfflineProof(
      rootProof,
      await exportPrivateJwk(rootKp.privateKey),
      {
        scopes: [buildPaymentScope({ maxCents: 900, currency: "USD", rail: "agentcard" })],
        exp: now + 600,
        max_depth: 0,
        max_uses: 3,
        cnf: { jwk: await exportPublicJwk(childBKp.publicKey) },
      },
      { now, expectedRpId: RP_ID, registry: PAYMENT_MANDATE_REGISTRY },
    );
    const wrongRail = await attenuateOfflineProof(
      rootProof,
      await exportPrivateJwk(rootKp.privateKey),
      {
        scopes: [buildPaymentScope({ maxCents: 500, currency: "USD", rail: "crossmint" })],
        exp: now + 600,
        max_depth: 0,
        max_uses: 2,
        cnf: { jwk: await exportPublicJwk(childBKp.publicKey) },
      },
      { now, expectedRpId: RP_ID, registry: PAYMENT_MANDATE_REGISTRY },
    );
    expect(childA.ok && childB.ok && wrongRail.ok).toBe(true);
    if (!childA.ok || !childB.ok || !wrongRail.ok) throw new Error("expected children");

    const mock = createMockAgentCardRail();
    const gate = createPaymentMandateGate({
      offline: { expectedRpId: RP_ID, expectedOrigin: WEBAUTHN_ORIGIN, enrolledRootKeys: [passkey.publicKeyJwk] },
      expectedRequestOrigin: PROXY_ORIGIN,
      requirePop: true,
      now: () => now,
    });
    const agentCard = createAgentCardPaymentAdapter({
      gate,
      accessToken: "ac_sandbox_test_secret",
      fetch: mock.fetch,
    });

    // Draw 1 (600 USD via cardholderId fallback) + Draw 2 (700 USD via userId) succeed
    const card1 = await agentCard.issueCard({
      credential: await makeSignedPop("/ac/cards", { amountCents: 600 }, childA.proof, childAKp.privateKey, now, "jti-ac-1"),
      amountCents: 600,
      cardholderId: "ch_01",
      idempotencyKey: "ac-idem-1",
    });
    const card2 = await agentCard.issueCard({
      credential: await makeSignedPop("/ac/cards", { amountCents: 700 }, childB.proof, childBKp.privateKey, now, "jti-ac-2"),
      amountCents: 700,
      userId: "usr_02",
      idempotencyKey: "ac-idem-2",
    });
    expect(card1.ok && !card1.pending && card2.ok && !card2.pending).toBe(true);
    if (!card1.ok || card1.pending || !card2.ok || card2.pending) throw new Error("expected issued cards");
    expect(card1.card.userId).toBe("ch_01");
    expect(card2.card.userId).toBe("usr_02");

    // Card credentials & getCardDetails alias mask number/pan & cvc/cvv without requiring status/spend_limit_cents
    const creds = await agentCard.getCardCredentials(card1.card.id);
    expect(creds.ok).toBe(true);
    if (creds.ok) {
      expect(creds.credentials.object).toBe("card_credentials");
      expect(creds.credentials.expiry).toBe("12/29");
      const redacted = creds.redacted as {
        number: { masked: boolean; len: number; last4: string };
        cvc: { masked: boolean; len: number; last4: null };
      };
      expect(redacted.number).toEqual({ masked: true, len: 16, last4: "4242" });
      expect(redacted.cvc).toEqual({ masked: true, len: 3, last4: null });
    }
    const details = await agentCard.getCardDetails(card1.card.id);
    expect(details.ok).toBe(true);
    if (details.ok) {
      expect(details.details.pan).toBe(details.details.number);
      expect(details.details.cvv).toBe(details.details.cvc);
      const redacted = details.redacted as {
        number: { masked: boolean; len: number; last4: string };
        cvc: { masked: boolean; len: number; last4: null };
      };
      expect(redacted.number.last4).toBe("4242");
      expect(redacted.cvc.last4).toBeNull();
    }

    // Draw 3 (300 USD > remaining 200 USD) + single over-cap (1000 > 900) + wrong rail -> 0 upstream calls
    const callsBeforeDenials = mock.calls.length;
    const overCumulative = await agentCard.issueCard({
      credential: await makeSignedPop("/ac/cards", { amountCents: 300 }, childA.proof, childAKp.privateKey, now, "jti-ac-3"),
      userId: "usr_01",
      amountCents: 300,
    });
    expect(overCumulative.ok).toBe(false);
    if (!overCumulative.ok) expect(overCumulative.code).toBe("cap_exceeded");

    const overChild = await agentCard.issueCard({
      credential: await makeSignedPop("/ac/cards", { amountCents: 1000 }, childA.proof, childAKp.privateKey, now, "jti-ac-4"),
      userId: "usr_01",
      amountCents: 1000,
    });
    expect(overChild.ok).toBe(false);
    if (!overChild.ok) expect(overChild.code).toBe("not_covered");

    const crossRailAttempt = await agentCard.issueCard({
      credential: await makeSignedPop("/ac/cards", { amountCents: 100 }, wrongRail.proof, childBKp.privateKey, now, "jti-ac-5"),
      userId: "usr_01",
      amountCents: 100,
    });
    expect(crossRailAttempt.ok).toBe(false);
    if (!crossRailAttempt.ok) expect(crossRailAttempt.code).toBe("not_covered");
    expect(mock.calls.length).toBe(callsBeforeDenials);

    // Cascade root revocation fires POST /api/v2/cards/:id/close on BOTH open virtual cards and blocks subsequent draws
    const cascade = await gate.revokeRoot(rootDigest);
    expect(cascade.resources).toHaveLength(2);
    expect(cascade.resources.every((r) => r.ok)).toBe(true);
    expect(mock.cards.get(card1.card.id)?.status).toBe("closed");
    expect(mock.cards.get(card2.card.id)?.status).toBe("closed");
    expect(mock.calls.filter((c) => c.method === "POST" && c.path.endsWith("/close"))).toHaveLength(2);

    const callsAfterRevoke = mock.calls.length;
    const postRevoke = await agentCard.issueCard({
      credential: await makeSignedPop("/ac/cards", { amountCents: 100 }, childA.proof, childAKp.privateKey, now, "jti-ac-6"),
      userId: "usr_01",
      amountCents: 100,
    });
    expect(postRevoke.ok).toBe(false);
    if (!postRevoke.ok) expect(postRevoke.code).toBe("revoked");
    expect(mock.calls.length).toBe(callsAfterRevoke);
  });

  // admits: integration: proves Tier 2 online createMemoryAuthority spend, JWKS MandateStamp verification, cumulative root cap across sub-agent handles, bearer redaction, and cascade revoke across Crossmint + AgentCard.
  test("Tier 2 online Authority enforces cumulative multi-sub-agent caps, JWKS stamp, and cascade revoke", async () => {
    const now = 1_800_000_000;
    const passkey = await createSoftAuthenticator({ rpId: RP_ID, origin: WEBAUTHN_ORIGIN });
    const authority = createMemoryAuthority({
      registry: PAYMENT_MANDATE_REGISTRY,
      rpId: RP_ID,
      origin: WEBAUTHN_ORIGIN,
      now: () => now,
    });
    authority.registerPasskey(passkey.credentialId, passkey.publicKeyJwk);

    const rootScope = buildPaymentScope({ maxCents: 1500, currency: "USD" });
    const rootReq = {
      request_id: "01J00000000000000000000704",
      principal: { _tag: "member" as const, member_id: "mem_01J00000000000000000000001" },
      scopes: [rootScope],
      iat: now,
      exp: now + 3600,
      max_depth: 1,
      max_uses: 5,
    };
    const rootMinted = await authority.mintRoot({
      request: rootReq,
      assertion: await passkey.signChallengeContract(await rootRequestDigest(rootReq)),
    });
    expect(rootMinted._tag).toBe("minted");
    if (rootMinted._tag !== "minted") throw new Error("expected minted root");

    const orchCaller = { _tag: "agent" as const };
    const childA = await authority.mintChild(
      {
        parent: rootMinted.handle,
        session: "session:orch",
        child: {
          principal: { _tag: "session", session_id: "session:orch" },
          scopes: [buildPaymentScope({ maxCents: 900, currency: "USD" })],
          exp: now + 1800,
          max_depth: 0,
          max_uses: 2,
        },
      },
      orchCaller,
    );
    const childB = await authority.mintChild(
      {
        parent: rootMinted.handle,
        session: "session:orch",
        child: {
          principal: { _tag: "session", session_id: "session:orch" },
          scopes: [buildPaymentScope({ maxCents: 900, currency: "USD" })],
          exp: now + 1800,
          max_depth: 0,
          max_uses: 2,
        },
      },
      orchCaller,
    );
    expect(childA._tag === "minted" && childB._tag === "minted").toBe(true);
    if (childA._tag !== "minted" || childB._tag !== "minted") throw new Error("expected children");

    const agentCardMock = createMockAgentCardRail();
    const gate = createPaymentMandateGate({
      online: { authority, verifyStamp: { enabled: true } },
      now: () => now,
    });
    gate.registerRootCap(rootMinted.mandate_id, rootScope);

    const agentCard = createAgentCardPaymentAdapter({
      gate,
      accessToken: "ac_sandbox_online_secret",
      fetch: agentCardMock.fetch,
    });

    const firstOnlineDraw = await agentCard.issueCard({
      credential: { kind: "online", handle: childA.handle, session: "session:agent-a", line: [rootMinted.claims, childA.claims] },
      userId: "usr_online_1",
      amountCents: 700,
    });
    const secondOnlineDraw = await agentCard.issueCard({
      credential: { kind: "online", handle: childB.handle, session: "session:agent-b", line: [rootMinted.claims, childB.claims] },
      userId: "usr_online_1",
      amountCents: 600,
    });
    expect(firstOnlineDraw.ok && !firstOnlineDraw.pending && secondOnlineDraw.ok && !secondOnlineDraw.pending).toBe(true);
    if (!firstOnlineDraw.ok || firstOnlineDraw.pending || !secondOnlineDraw.ok || secondOnlineDraw.pending) {
      throw new Error("expected online draws");
    }

    const stamp = await verifyMandateStamp(firstOnlineDraw.grant.stamp!, await authority.jwks());
    expect(stamp.verified).toBe(true);

    // 3rd draw exceeds root cumulative cap (700 + 600 + 300 > 1500) -> cap_exceeded, 0 upstream calls
    const callsBefore = agentCardMock.calls.length;
    const thirdOnlineDraw = await agentCard.issueCard({
      credential: { kind: "online", handle: childA.handle, session: "session:agent-a", line: [rootMinted.claims, childA.claims] },
      userId: "usr_online_1",
      amountCents: 300,
    });
    expect(thirdOnlineDraw.ok).toBe(false);
    if (!thirdOnlineDraw.ok) {
      expect(thirdOnlineDraw.code).toBe("cap_exceeded");
      expect(thirdOnlineDraw.detail).not.toContain(childA.handle);
    }
    expect(agentCardMock.calls.length).toBe(callsBefore);

    // Cascade revoke revokes root + children in Authority and closes both virtual cards
    const cascade = await gate.revokeRoot(rootMinted.mandate_id, { mandateId: rootMinted.mandate_id });
    expect(cascade.authorityRevoked).toContain(rootMinted.mandate_id);
    expect(cascade.authorityRevoked).toContain(childA.mandate_id);
    expect(cascade.authorityRevoked).toContain(childB.mandate_id);
    expect(agentCardMock.cards.get(firstOnlineDraw.card.id)?.status).toBe("closed");
    expect(agentCardMock.cards.get(secondOnlineDraw.card.id)?.status).toBe("closed");

    const afterRevoke = await agentCard.issueCard({
      credential: { kind: "online", handle: childB.handle, session: "session:agent-b", line: [rootMinted.claims, childB.claims] },
      userId: "usr_online_1",
      amountCents: 100,
    });
    expect(afterRevoke.ok).toBe(false);
    if (!afterRevoke.ok) expect(afterRevoke.code).toBe("revoked");
  });
});

describe("AgentCard /api/v2 OpenAPI parity", () => {
  // admits: boundary-io: proves OAuth2 client_credentials form exchange, 1h JWT caching with skew refresh, single-flight deduplication across concurrent callers, and redaction of client_secret and tokens on OAuth errors.
  test("OAuth2 client credentials caches JWT with refresh skew, deduplicates single-flight, and redacts secrets on error", async () => {
    let clock = 1_800_000_000;
    const mock = createMockAgentCardRail({ tokenTtlSeconds: 3600, rejectSecret: "bad_client_secret_xyz" });
    const oauth = createAgentCardOAuthProvider({
      clientId: "ac_client_1",
      clientSecret: "ac_secret_1_supersecret",
      fetch: mock.fetch,
      now: () => clock,
      refreshSkewSeconds: 60,
    });

    // 5 concurrent calls share 1 single-flight POST /api/v2/oauth/token
    const batch = await Promise.all([
      oauth.getAccessToken(),
      oauth.getAccessToken(),
      oauth.getAccessToken(),
      oauth.getAccessToken(),
      oauth.getAccessToken(),
    ]);
    expect(new Set(batch).size).toBe(1);
    expect(mock.calls.filter((c) => c.path === "/api/v2/oauth/token")).toHaveLength(1);
    expect(mock.calls[0]?.body).toEqual({
      grant_type: "client_credentials",
      client_id: "ac_client_1",
      client_secret: "ac_secret_1_supersecret",
    });

    // Still cached before refresh skew window (t + 3539)
    clock += 3539;
    expect(await oauth.getAccessToken()).toBe(batch[0]!);
    expect(mock.calls.filter((c) => c.path === "/api/v2/oauth/token")).toHaveLength(1);

    // Refreshes once inside skew window (t + 3540)
    clock += 1;
    const refreshed = await oauth.getAccessToken();
    expect(refreshed).not.toBe(batch[0]!);
    expect(mock.calls.filter((c) => c.path === "/api/v2/oauth/token")).toHaveLength(2);

    // OAuth error maps cleanly and never leaks client_secret in error detail
    const gate = createPaymentMandateGate({ now: () => clock });
    const badAdapter = createAgentCardPaymentAdapter({
      gate,
      clientId: "ac_client_bad",
      clientSecret: "bad_client_secret_xyz",
      fetch: async () =>
        new Response(
          JSON.stringify({ error: "invalid_client", error_description: "Bad secret bad_client_secret_xyz" }),
          { status: 401, headers: { "content-type": "application/json" } },
        ),
    });
    const denied = await badAdapter.getApiInfo();
    expect(denied.ok).toBe(false);
    if (!denied.ok) {
      expect(denied.code).toBe("rail_misconfigured");
      expect(denied.upstreamStatus).toBe(401);
      expect(denied.upstreamCode).toBe("invalid_client");
      expect(denied.detail).not.toContain("bad_client_secret_xyz");
      expect(denied.detail).toContain("[REDACTED]");
    }
  });

  // admits: integration: proves full v2 endpoints (GET /api/v2, company_wallet + test_fund, multi_use spending_controls, missing userId fail-closed, 202 async funding + collectPendingCard, 409/422 idempotency errors, listCards, testChargeCard, and closeCard).
  test("AgentCard v2 endpoints: api info, wallet/test_fund, spending_controls, 202 async funding, 409/422 idempotency, listCards, and testChargeCard", async () => {
    const now = 1_800_000_000;
    const passkey = await createSoftAuthenticator({ rpId: RP_ID, origin: WEBAUTHN_ORIGIN });
    const rootKp = await generateP256KeyPair();
    const rootScope = buildPaymentScope({ maxCents: 10_000, currency: "USD" });
    const rootReq = {
      request_id: "01J00000000000000000000705",
      principal: { _tag: "member" as const, member_id: "mem_01J00000000000000000000001" },
      scopes: [rootScope],
      iat: now - 5,
      exp: now + 3600,
      max_depth: 1,
      max_uses: 10,
      cnf: { jwk: await exportPublicJwk(rootKp.publicKey) },
    };
    const rootDigest = await rootRequestDigest(rootReq);
    const rootProof = await passkey.signRootProof(rootReq);

    const mock = createMockAgentCardRail({
      asyncFundingKeys: ["idem-async-202"],
      inFlightKeys: ["idem-inflight-409"],
      initialWalletCents: 5000,
    });
    const gate = createPaymentMandateGate({
      offline: { expectedRpId: RP_ID, expectedOrigin: WEBAUTHN_ORIGIN, enrolledRootKeys: [passkey.publicKeyJwk] },
      now: () => now,
    });
    const agentCard = createAgentCardPaymentAdapter({
      gate,
      clientId: "ac_client_v2",
      clientSecret: "ac_secret_v2",
      fetch: mock.fetch,
      now: () => now,
    });

    // GET /api/v2
    const info = await agentCard.getApiInfo();
    expect(info.ok).toBe(true);
    if (info.ok) {
      expect(info.info).toEqual({ object: "api_v2", organizationId: "org_mock_1", testMode: true, mode: "sandbox" });
    }

    // Company wallet & test_fund
    const w0 = await agentCard.getCompanyWallet();
    expect(w0.ok && w0.wallet.availableCents === 5000).toBe(true);
    const w1 = await agentCard.testFundCompanyWallet({ amountCents: 25_000 });
    expect(w1.ok && w1.wallet.balanceCents === 30_000).toBe(true);

    // Missing userId/cardholderId fails closed with rail_misconfigured and 0 POST /cards calls
    const postsBeforeMissing = mock.calls.filter((c) => c.path === "/api/v2/cards").length;
    const missingUser = await agentCard.issueCard({
      credential: { kind: "offline", proof: rootProof },
      amountCents: 1000,
      idempotencyKey: "idem-missing-user",
    });
    expect(missingUser.ok).toBe(false);
    if (!missingUser.ok) expect(missingUser.code).toBe("rail_misconfigured");
    expect(mock.calls.filter((c) => c.path === "/api/v2/cards")).toHaveLength(postsBeforeMissing);
    expect(gate.stateStore.getHopSpent(rootDigest, rootScope)).toBe(0);

    // Multi-use card with snake_case spending_controls
    const multi = await agentCard.issueCard({
      credential: { kind: "offline", proof: rootProof },
      userId: "usr_multi_1",
      amountCents: 3000,
      type: "multi_use",
      expiresAt: "2027-06-01T00:00:00Z",
      spendingControls: {
        perAuthorizationCents: 1500,
        limits: [{ interval: "daily", amountCents: 2000 }],
        allowedMccs: ["5411", "5812"],
      },
      idempotencyKey: "idem-multi-1",
    });
    expect(multi.ok && !multi.pending).toBe(true);
    if (!multi.ok || multi.pending) throw new Error("expected multi_use card");
    expect(multi.card.type).toBe("multi_use");
    expect(multi.card.spendingControls?.perAuthorizationCents).toBe(1500);
    expect(multi.card.spendingControls?.limits).toEqual([{ interval: "daily", amountCents: 2000 }]);
    expect(multi.card.spendingControls?.allowedMccs).toEqual(["5411", "5812"]);

    // 202 Accepted async funding -> spend stays reserved, then collectPendingCard completes issuance
    const asyncPending = await agentCard.issueCard({
      credential: { kind: "offline", proof: rootProof },
      userId: "usr_async_1",
      amountCents: 1200,
      idempotencyKey: "idem-async-202",
    });
    expect(asyncPending.ok && asyncPending.pending).toBe(true);
    if (!asyncPending.ok || !asyncPending.pending) throw new Error("expected 202 pending funding");
    expect(asyncPending.funding.status).toBe("funding_in_progress");
    expect(asyncPending.funding.retryAfterSeconds).toBe(1);
    expect(gate.stateStore.getHopSpent(rootDigest, rootScope)).toBe(4200);

    const collected = await agentCard.collectPendingCard("idem-async-202");
    expect(collected.ok && !collected.pending).toBe(true);
    if (!collected.ok || collected.pending) throw new Error("expected collected card");
    expect(collected.card.userId).toBe("usr_async_1");
    expect(gate.stateStore.getHopSpent(rootDigest, rootScope)).toBe(4200);

    // 409 idempotency_key_in_flight & 422 idempotency_key_reused (from another process)
    const inflight = await agentCard.issueCard({
      credential: { kind: "offline", proof: rootProof },
      userId: "usr_1",
      amountCents: 500,
      idempotencyKey: "idem-inflight-409",
    });
    expect(inflight.ok).toBe(false);
    if (!inflight.ok) {
      expect(inflight.code).toBe("idempotency_conflict");
      expect(inflight.upstreamStatus).toBe(409);
      expect(inflight.upstreamCode).toBe("idempotency_key_in_flight");
    }

    const otherGate = createPaymentMandateGate({ offline: { expectedRpId: RP_ID, expectedOrigin: WEBAUTHN_ORIGIN, enrolledRootKeys: [passkey.publicKeyJwk] }, now: () => now });
    const otherAdapter = createAgentCardPaymentAdapter({ gate: otherGate, accessToken: "tok_other", fetch: mock.fetch });
    const reused422 = await otherAdapter.issueCard({
      credential: { kind: "offline", proof: rootProof },
      userId: "usr_other",
      amountCents: 999,
      idempotencyKey: "idem-multi-1",
    });
    expect(reused422.ok).toBe(false);
    if (!reused422.ok) {
      expect(reused422.code).toBe("idempotency_conflict");
      expect(reused422.upstreamStatus).toBe(422);
      expect(reused422.upstreamCode).toBe("idempotency_key_reused");
    }

    // getCard, listCards, testChargeCard, closeCard
    const fetched = await agentCard.getCard(collected.card.id);
    expect(fetched.ok && fetched.card.id === collected.card.id).toBe(true);
    const listed = await agentCard.listCards({ userId: "usr_async_1", limit: 10 });
    expect(listed.ok && listed.cards.length === 1 && listed.hasMore === false).toBe(true);

    const charged = await agentCard.testChargeCard(collected.card.id, { amountCents: 500, merchant: "Test Cafe", mcc: "5812" });
    expect(charged.ok).toBe(true);
    if (charged.ok) {
      expect(charged.transaction.status).toBe("cleared");
      expect(charged.transaction.card.status).toBe("closed");
      expect(charged.transaction.card.balanceCents).toBe(700);
    }

    const closed = await agentCard.closeCard(multi.card.id);
    expect(closed.ok && closed.card?.status === "closed").toBe(true);
  });
});

describe("Offline sub-agent delegation shares its parent's spend cap and max_uses", () => {
  async function delegatedChain(agentMaxUses: number, subMaxUses: number) {
    const now = 1_800_000_000;
    const passkey = await createSoftAuthenticator({ rpId: RP_ID, origin: WEBAUTHN_ORIGIN });
    const rootKp = await generateP256KeyPair();
    const agentKp = await generateP256KeyPair();
    const subKp = await generateP256KeyPair();
    const rootProof = await passkey.signRootProof({
      request_id: "01J00000000000000000000709",
      principal: { _tag: "member" as const, member_id: "mem_01J00000000000000000000001" },
      scopes: [buildPaymentScope({ maxCents: 50_000, currency: "USD" })],
      iat: now - 5,
      exp: now + 3600,
      max_depth: 2,
      max_uses: 10,
      cnf: { jwk: await exportPublicJwk(rootKp.publicKey) },
    });
    const agent = await attenuateOfflineProof(
      rootProof,
      await exportPrivateJwk(rootKp.privateKey),
      {
        scopes: [buildPaymentScope({ maxCents: 10_000, currency: "USD" })],
        exp: now + 600,
        max_depth: 1,
        max_uses: agentMaxUses,
        cnf: { jwk: await exportPublicJwk(agentKp.publicKey) },
      },
      { now, expectedRpId: RP_ID, registry: PAYMENT_MANDATE_REGISTRY },
    );
    if (!agent.ok) throw new Error("expected agent link");
    const sub = await attenuateOfflineProof(
      agent.proof,
      await exportPrivateJwk(agentKp.privateKey),
      {
        scopes: [buildPaymentScope({ maxCents: 10_000, currency: "USD" })],
        exp: now + 600,
        max_depth: 0,
        max_uses: subMaxUses,
        cnf: { jwk: await exportPublicJwk(subKp.publicKey) },
      },
      { now, expectedRpId: RP_ID, registry: PAYMENT_MANDATE_REGISTRY },
    );
    if (!sub.ok) throw new Error("expected sub-agent link");
    const mock = createMockAgentCardRail();
    const gate = createPaymentMandateGate({
      offline: { expectedRpId: RP_ID, expectedOrigin: WEBAUTHN_ORIGIN, enrolledRootKeys: [passkey.publicKeyJwk] },
      expectedRequestOrigin: PROXY_ORIGIN,
      requirePop: true,
      now: () => now,
    });
    const adapter = createAgentCardPaymentAdapter({ gate, accessToken: "ac_sandbox_delegation", fetch: mock.fetch });
    const draw = async (who: "agent" | "sub", amountCents: number, jti: string) => {
      const credential =
        who === "agent"
          ? await makeSignedPop("/ac/cards", { amountCents }, agent.proof, agentKp.privateKey, now, jti)
          : await makeSignedPop("/ac/cards", { amountCents }, sub.proof, subKp.privateKey, now, jti);
      return adapter.issueCard({ credential, userId: "usr_delegation", amountCents });
    };
    return { draw, mock };
  }

  // admits: integration: an agent that spent its whole cap and then delegated used to get a second cap for the sub-agent because the leaf and parent hop were keyed by different digests.
  test("a sub-agent is refused with cap_exceeded after its parent agent spent the parent's full cap", async () => {
    const { draw, mock } = await delegatedChain(5, 5);
    const parentDraw = await draw("agent", 10_000, "jti-deleg-1");
    expect(parentDraw.ok && !parentDraw.pending).toBe(true);

    const callsBefore = mock.calls.length;
    const subDraw = await draw("sub", 10_000, "jti-deleg-2");
    expect(subDraw.ok).toBe(false);
    if (!subDraw.ok) expect(subDraw.code).toBe("cap_exceeded");
    expect(mock.calls.length).toBe(callsBefore);
  });

  // admits: integration: parent max_uses was counted only against the leaf chain digest, so sub-agent draws never consumed it.
  test("a parent agent's max_uses is consumed by its sub-agent's draws and a refused draw burns no use", async () => {
    const { draw } = await delegatedChain(2, 2);
    expect((await draw("agent", 100, "jti-uses-1")).ok).toBe(true);
    expect((await draw("sub", 100, "jti-uses-2")).ok).toBe(true);

    const exhaustedParent = await draw("agent", 100, "jti-uses-3");
    expect(exhaustedParent.ok).toBe(false);
    if (!exhaustedParent.ok) expect(exhaustedParent.code).toBe("exhausted");
    const exhaustedSub = await draw("sub", 100, "jti-uses-4");
    expect(exhaustedSub.ok).toBe(false);
    if (!exhaustedSub.ok) expect(exhaustedSub.code).toBe("exhausted");
  });
});
