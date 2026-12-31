/**
 * Standalone Mandate Payment Rails Demo (Crossmint + AgentCard).
 *
 * Modes:
 *   node index.mjs              -- Zero-account deterministic mock dry-run (default)
 *   node index.mjs --mode live  -- Live Crossmint staging/prod + AgentCard credentials
 *
 * Demonstrates:
 *  1. Human passkey root Mandate (`payments:spend?currency=GBP&max=1500`)
 *  2. Widened child rejection (`widened`) + monotonic sub-agent attenuation (`cnf.jwk` PoP)
 *  3. Crossmint custom RS256 JWKS auth + Mandate digest embedded in order-intent `description`
 *  4. Draw #1 (Crossmint, 600) + Draw #2 (AgentCard, 700) within 1500 cumulative cap
 *  5. Duplicate `Idempotency-Key` replay blocked fail-closed (`idempotency_conflict`, 0 upstream calls)
 *  6. Draw #3 (300) exceeding cumulative cap (600 + 700 + 300 > 1500) blocked fail-closed (0 upstream calls)
 *  7. 1-byte tampered child proof blocked fail-closed (`invalid_signature`, 0 upstream calls)
 *  8. Cascade root revocation cancelling Crossmint order intent (`DELETE`) + AgentCard (`POST /close`)
 *  9. Tier 2 online `createMemoryAuthority` spend, JWKS stamp verification, and instant cascade revoke
 */

import assert from "node:assert/strict";
import {
  attenuateOfflineProof,
  base64UrlDecode,
  base64UrlEncode,
  createMemoryAuthority,
  describeMandateScope,
  exportPrivateJwk,
  exportPublicJwk,
  generateP256KeyPair,
  rootRequestDigest,
  verifyMandateStamp,
} from "@sibylline-labs/mandate";
import { createSoftAuthenticator } from "@sibylline-labs/mandate/testing";
import {
  buildPaymentScope,
  createAgentCardPaymentAdapter,
  createCrossmintPaymentAdapter,
  createPaymentMandateGate,
  createRs256JwtAuthProvider,
  generateRs256KeyPair,
  PAYMENT_MANDATE_REGISTRY,
  signPaymentRequest,
} from "@sibylline-labs/mandate-payments";
import { runLiveMode } from "./live.mjs";
import { createMockAgentCardRail, createMockCrossmintRail } from "./mock-rails.mjs";

const RP_ID = "payments.example";
const WEBAUTHN_ORIGIN = `https://${RP_ID}`;
const PROXY_ORIGIN = "https://pay-proxy.example";
const now = () => Math.floor(Date.now() / 1000);

function tamperLastByte(base64url) {
  const bytes = base64UrlDecode(base64url);
  assert.ok(bytes && bytes.length > 0);
  bytes[bytes.length - 1] ^= 0x01;
  return base64UrlEncode(bytes);
}

async function signedPopCredential(path, payload, proof, leafPrivateKey, jti) {
  const body = JSON.stringify(payload);
  const url = `${PROXY_ORIGIN}${path}`;
  const signed = await signPaymentRequest({ method: "POST", url, body }, proof, leafPrivateKey, { iat: now(), jti });
  return {
    kind: "http_pop",
    request: new Request(url, { method: "POST", headers: signed.headers, body }),
  };
}

async function runMockDemo() {
  console.log("=== Mandate Payment Rails Demo (Crossmint + AgentCard) ===\n");

  const issuedAt = now();
  const passkey = await createSoftAuthenticator({ rpId: RP_ID, origin: WEBAUTHN_ORIGIN });
  const orchestratorKp = await generateP256KeyPair();
  const subAgentCrossmintKp = await generateP256KeyPair();
  const subAgentCardKp = await generateP256KeyPair();

  // 1. Human passkey signs root Mandate (GBP 15.00 cumulative ceiling)
  const rootScope = buildPaymentScope({ maxCents: 1500, currency: "GBP" });
  const rootRequest = {
    request_id: "01J00000000000000000000901",
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
    scopes: [rootScope],
    iat: issuedAt - 5,
    exp: issuedAt + 3600,
    max_depth: 2,
    max_uses: 5,
    cnf: { jwk: await exportPublicJwk(orchestratorKp.publicKey) },
  };
  const rootDigest = await rootRequestDigest(rootRequest);
  const rootProof = await passkey.signRootProof(rootRequest);
  const sentence = describeMandateScope(rootScope, { registry: PAYMENT_MANDATE_REGISTRY });
  console.log("[1] Human signed root Mandate (WebAuthn ES256, UP=1, UV=1):");
  console.log(`    Scope    : ${rootScope}`);
  console.log(`    Sentence : ${sentence}`);
  console.log(`    Digest   : ${rootDigest}`);

  // 2. Widening attempt rejected; strictly narrower child Mandates attenuated for sub-agents
  const widened = await attenuateOfflineProof(
    rootProof,
    await exportPrivateJwk(orchestratorKp.privateKey),
    { scopes: [buildPaymentScope({ maxCents: 2500, currency: "GBP" })], exp: issuedAt + 900, max_depth: 0, max_uses: 1 },
    { now: issuedAt, expectedRpId: RP_ID, registry: PAYMENT_MANDATE_REGISTRY },
  );
  assert.equal(widened.ok, false);
  assert.equal(widened.code, "widened");
  console.log(`\n[2] Widened child attempt (2500 > 1500) -> ${widened.code}`);

  const childCrossmint = await attenuateOfflineProof(
    rootProof,
    await exportPrivateJwk(orchestratorKp.privateKey),
    {
      scopes: [buildPaymentScope({ maxCents: 800, currency: "GBP", rail: "crossmint" })],
      exp: issuedAt + 900,
      max_depth: 0,
      max_uses: 3,
      cnf: { jwk: await exportPublicJwk(subAgentCrossmintKp.publicKey) },
    },
    { now: issuedAt, expectedRpId: RP_ID, registry: PAYMENT_MANDATE_REGISTRY },
  );
  const childAgentCard = await attenuateOfflineProof(
    rootProof,
    await exportPrivateJwk(orchestratorKp.privateKey),
    {
      scopes: [buildPaymentScope({ maxCents: 800, currency: "GBP", rail: "agentcard" })],
      exp: issuedAt + 900,
      max_depth: 0,
      max_uses: 3,
      cnf: { jwk: await exportPublicJwk(subAgentCardKp.publicKey) },
    },
    { now: issuedAt, expectedRpId: RP_ID, registry: PAYMENT_MANDATE_REGISTRY },
  );
  assert.equal(childCrossmint.ok && childAgentCard.ok, true);
  console.log("    Attenuated sub-agent A (crossmint, max=800 GBP) and sub-agent B (agentcard, max=800 GBP)");

  // 3. Configure shared Mandate gate, custom RS256 JWKS auth, and both rail adapters
  const rsaKp = await generateRs256KeyPair();
  const rs256Auth = createRs256JwtAuthProvider({
    issuer: "https://auth.payments.example/mandate",
    kid: "pay-demo-rs256-1",
    privateKey: rsaKp.privateKey,
    publicKey: rsaKp.publicKey,
    subject: "buyer-demo-1",
    email: "buyer@example.com",
  });
  const crossmintMock = createMockCrossmintRail({ verifyUserJwt: (jwt) => rs256Auth.verifyUserJwt(jwt, "buyer-demo-1") });
  const agentCardMock = createMockAgentCardRail();
  const gate = createPaymentMandateGate({ offline: { expectedRpId: RP_ID, expectedOrigin: WEBAUTHN_ORIGIN, enrolledRootKeys: [passkey.publicKeyJwk] }, expectedRequestOrigin: PROXY_ORIGIN, requirePop: true });
  const crossmint = createCrossmintPaymentAdapter({ gate, apiKey: "ck_staging_demo_client_key", environment: "staging", getUserJwt: () => rs256Auth.getUserJwt(), fetch: crossmintMock.fetch });
  const agentCard = createAgentCardPaymentAdapter({ gate, clientId: "ac_client_demo", clientSecret: "ac_secret_demo", fetch: agentCardMock.fetch });
  const apiInfo = await agentCard.getApiInfo();
  const wallet = await agentCard.getCompanyWallet();
  assert.equal(apiInfo.ok && apiInfo.info.testMode && wallet.ok && wallet.wallet.availableCents >= 1000, true);

  // 4. Create Crossmint order intent embedding Mandate digest in description
  const intentCred = await signedPopCredential("/crossmint/order-intents", { amountCents: 1500, currency: "GBP" }, rootProof, orchestratorKp.privateKey, "jti-intent-1");
  const createdIntent = await crossmint.createOrderIntent({
    credential: intentCred,
    paymentMethodId: "pm_demo_visa_4242",
    amountCents: 1500,
    currency: "GBP",
    merchant: { name: "Acme Store", url: "https://shop.example.com", countryCode: "GB" },
    summary: "Bounded shopping budget",
  });
  assert.equal(createdIntent.ok, true);
  assert.ok(createdIntent.intent.description.includes(createdIntent.grant.chainDigest));
  console.log(`\n[3] Crossmint order intent created: ${createdIntent.intent.orderIntentId} (RS256 JWKS verified, Mandate digest in description)`);

  // 5. Draw 1 (Sub-agent A -> Crossmint mintCredential, 600 GBP) + idempotency replay check
  const draw1 = await crossmint.mintCredential({
    credential: await signedPopCredential("/crossmint/mint", { amountCents: 600, currency: "GBP" }, childCrossmint.proof, subAgentCrossmintKp.privateKey, "jti-cm-1"),
    orderIntentId: createdIntent.intent.orderIntentId,
    amountCents: 600,
    currency: "GBP",
    idempotencyKey: "idem-draw-1",
  });
  assert.equal(draw1.ok, true);
  assert.equal(draw1.redacted.credential.number.masked, true);
  assert.equal(draw1.redacted.credential.cvc.last4, null);
  console.log(`[4a] Draw 1 (Crossmint 600 GBP, X-Mandate-Pop) -> minted ${draw1.minted.id} (PAN/CVC redacted, cumulative=600/1500)`);

  const callsBeforeReplay = crossmintMock.calls.length;
  const replayDraw = await crossmint.mintCredential({
    credential: await signedPopCredential("/crossmint/mint", { amountCents: 600, currency: "GBP" }, childCrossmint.proof, subAgentCrossmintKp.privateKey, "jti-cm-1-replay"),
    orderIntentId: createdIntent.intent.orderIntentId,
    amountCents: 600,
    currency: "GBP",
    idempotencyKey: "idem-draw-1",
  });
  assert.equal(replayDraw.ok, false);
  assert.equal(replayDraw.code, "idempotency_conflict");
  assert.equal(crossmintMock.calls.length, callsBeforeReplay);
  console.log(`[4b] Duplicate Idempotency-Key replay -> ${replayDraw.code} (0 duplicate upstream calls)`);

  // 6. Draw 2 (Sub-agent B -> AgentCard issueCard, 700 GBP)
  const draw2 = await agentCard.issueCard({
    credential: await signedPopCredential("/agentcard/cards", { amountCents: 700, currency: "GBP" }, childAgentCard.proof, subAgentCardKp.privateKey, "jti-ac-2"),
    userId: "usr_demo_1",
    amountCents: 700,
    currency: "GBP",
    idempotencyKey: "idem-card-2",
  });
  assert.equal(draw2.ok && !draw2.pending, true);
  const creds2 = await agentCard.getCardCredentials(draw2.card.id);
  assert.equal(creds2.ok && creds2.redacted.number.masked && creds2.redacted.cvc.last4 === null, true);
  console.log(`[5] Draw 2 (AgentCard 700 GBP, X-Mandate-Pop) -> issued ${draw2.card.id} (last4=${draw2.card.last4}, cumulative=1300/1500)`);

  // 7. Draw 3 (Sub-agent A -> 300 GBP: under child cap 800, exceeds root cap 1500)
  const crossmintCallsBeforeCap = crossmintMock.calls.length;
  const draw3 = await crossmint.mintCredential({
    credential: await signedPopCredential("/crossmint/mint", { amountCents: 300, currency: "GBP" }, childCrossmint.proof, subAgentCrossmintKp.privateKey, "jti-cm-3"),
    orderIntentId: createdIntent.intent.orderIntentId,
    amountCents: 300,
    currency: "GBP",
    idempotencyKey: "idem-draw-3",
  });
  assert.equal(draw3.ok, false);
  assert.equal(draw3.code, "cap_exceeded");
  assert.equal(crossmintMock.calls.length, crossmintCallsBeforeCap);
  console.log(`[6] Draw 3 (300 GBP exceeds remaining 200 GBP root cap) -> ${draw3.code} (0 upstream calls)`);

  // 8. Tampered child proof -> fail closed with 0 upstream calls
  const tamperedProof = structuredClone(childAgentCard.proof);
  tamperedProof.root.webauthn.signature = tamperLastByte(tamperedProof.root.webauthn.signature);
  const agentCardCallsBeforeTamper = agentCardMock.calls.length;
  const tamperedDraw = await agentCard.issueCard({
    credential: await signedPopCredential("/agentcard/cards", { amountCents: 100, currency: "GBP" }, tamperedProof, subAgentCardKp.privateKey, "jti-ac-tamper"),
    userId: "usr_demo_1",
    amountCents: 100,
    currency: "GBP",
  });
  assert.equal(tamperedDraw.ok, false);
  assert.equal(tamperedDraw.code, "invalid_signature");
  assert.equal(agentCardMock.calls.length, agentCardCallsBeforeTamper);
  console.log(`[7] 1-byte tampered child proof -> ${tamperedDraw.code} (0 upstream calls)`);

  // 9. Cascade root revocation cancels Crossmint order intent AND closes AgentCard virtual card
  const cascade = await gate.revokeRoot(rootDigest);
  assert.equal(cascade.resources.length, 2);
  assert.ok(cascade.resources.every((r) => r.ok));
  assert.equal(crossmintMock.intents.get(createdIntent.intent.orderIntentId)?.status, "cancelled");
  assert.equal(agentCardMock.cards.get(draw2.card.id)?.status, "closed");
  console.log(`[8a] Cascade revokeRoot() -> cancelled Crossmint ${createdIntent.intent.orderIntentId} & closed AgentCard ${draw2.card.id}`);

  const callsAfterRevoke = agentCardMock.calls.length;
  const afterRevoke = await agentCard.issueCard({
    credential: await signedPopCredential("/agentcard/cards", { amountCents: 100, currency: "GBP" }, childAgentCard.proof, subAgentCardKp.privateKey, "jti-ac-after"),
    userId: "usr_demo_1",
    amountCents: 100,
    currency: "GBP",
  });
  assert.equal(afterRevoke.ok, false);
  assert.equal(afterRevoke.code, "revoked");
  assert.equal(agentCardMock.calls.length, callsAfterRevoke);
  console.log(`[8b] Post-revoke sub-agent draw -> ${afterRevoke.code} (0 upstream calls)`);

  // 10. Tier 2 online Authority spend + JWKS stamp + instant cascade revoke
  const authority = createMemoryAuthority({ registry: PAYMENT_MANDATE_REGISTRY, rpId: RP_ID, origin: WEBAUTHN_ORIGIN });
  authority.registerPasskey(passkey.credentialId, passkey.publicKeyJwk);
  const onlineReq = {
    request_id: "01J00000000000000000000902",
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
    scopes: [buildPaymentScope({ maxCents: 1500, currency: "USD" })],
    iat: issuedAt, exp: issuedAt + 3600, max_depth: 1, max_uses: 3,
  };
  const mintedRoot = await authority.mintRoot({ request: onlineReq, assertion: await passkey.signChallengeContract(await rootRequestDigest(onlineReq)) });
  assert.equal(mintedRoot._tag, "minted");

  const onlineGate = createPaymentMandateGate({ online: { authority, verifyStamp: { enabled: true } } });
  onlineGate.registerRootCap(mintedRoot.mandate_id, onlineReq.scopes[0]);
  const onlineAgentCard = createAgentCardPaymentAdapter({ gate: onlineGate, accessToken: "ac_sandbox_online", fetch: agentCardMock.fetch });
  const onlineDraw = await onlineAgentCard.issueCard({
    credential: { kind: "online", handle: mintedRoot.handle, session: "session:checkout-worker-1", line: [mintedRoot.claims] },
    userId: "usr_demo_1", amountCents: 900, currency: "USD",
  });
  assert.equal(onlineDraw.ok && !onlineDraw.pending, true);
  const stampCheck = await verifyMandateStamp(onlineDraw.grant.stamp, await authority.jwks());
  assert.equal(stampCheck.verified, true);
  await onlineGate.revokeRoot(mintedRoot.mandate_id, { mandateId: mintedRoot.mandate_id });
  assert.equal(agentCardMock.cards.get(onlineDraw.card.id)?.status, "closed");
  console.log(`[9] Tier 2 online Authority spend (900 USD) -> JWKS stamp verified (kid=${stampCheck.kid}), cascade revoked ${onlineDraw.card.id}`);

  console.log("\nALL PAYMENT RAILS CHECKS PASSED.");
}

if (process.argv.includes("--mode") && process.argv[process.argv.indexOf("--mode") + 1] === "live") {
  await runLiveMode();
} else {
  await runMockDemo();
}
