/**
 * Standalone Executor refunds example (< 5 minutes, zero external accounts).
 *
 * Demonstrates:
 *  1. Passkey-signed Tier 1 root Mandate with WYSIWYS canonical digest
 *  2. Monotonic sub-agent attenuation (`narrows()`) + widening rejection
 *  3. Executor `createMandateApproval` + `guardMandateHandler` autonomous execution
 *  4. Out-of-scope bounds denial returning structured `mandate_required` + `sign_url`
 *  5. 1-byte tamper fail-closed refusal (`tamper: true`, no `sign_url`)
 *  6. Tier 2 online `createMemoryAuthority` single-use spend, JWKS stamp check,
 *     budget exhaustion, and instant revocation with zero bearer leakage
 */

import assert from "node:assert/strict";
import {
  attenuateOfflineProof,
  base64UrlDecode,
  base64UrlEncode,
  createMemoryAuthority,
  describeMandateScope,
  exportPublicJwk,
  generateP256KeyPair,
  rootRequestDigest,
  verifyMandateStamp,
} from "@sibylline-labs/mandate";
import { createSoftAuthenticator } from "@sibylline-labs/mandate/testing";
import {
  createMandateApproval,
  createMandateVerifier,
  guardMandateHandler,
  stripCredentialFromInput,
} from "@sibylline-labs/mandate-executor/core";
import { mapRefundScope, REFUND_REGISTRY } from "./scopes.mjs";

const now = () => Math.floor(Date.now() / 1000);
const RP_ID = "refunds.example";
const SIGN_URL_BASE = "https://signer.example/mandates/sign";

function tamperLastByte(base64url) {
  const bytes = base64UrlDecode(base64url);
  assert.ok(bytes && bytes.length > 0, "expected canonical base64url signature");
  bytes[bytes.length - 1] ^= 0x01;
  return base64UrlEncode(bytes);
}

async function main() {
  console.log("=== Mandate + Executor Refunds Quickstart ===\n");

  // 1. Human passkey ceremony (local software WebAuthn authenticator — no account needed)
  const passkey = await createSoftAuthenticator({ rpId: RP_ID, origin: `https://${RP_ID}` });
  const rootAgentKey = await generateP256KeyPair();
  const rootAgentPub = await exportPublicJwk(rootAgentKey.publicKey);
  const rootScope = "mandate:refund:issue?amount_cents=10000&currencies=EUR,USD&merchant=url:shop.example/acme";

  const issuedAt = now();
  const rootRequest = {
    request_id: "req_refund_root_01",
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
    scopes: [rootScope],
    iat: issuedAt,
    exp: issuedAt + 3600,
    max_depth: 1,
    max_uses: 3,
    cnf: { jwk: rootAgentPub },
  };
  const digest = await rootRequestDigest(rootRequest);
  const rootProof = await passkey.signRootProof(rootRequest);
  const sentence = describeMandateScope(rootScope, { registry: REFUND_REGISTRY });
  assert.ok(sentence && sentence.includes("Issue refunds up to 10000 cents"));
  console.log("[1] Human signed root Mandate (WYSIWYS):");
  console.log(`    Sentence : ${sentence}`);
  console.log(`    Digest   : ${digest}`);

  // 2. Root agent attenuates a narrower child Mandate for a billing sub-agent
  const billingAgentKey = await generateP256KeyPair();
  const billingAgentPub = await exportPublicJwk(billingAgentKey.publicKey);
  const childScope = "mandate:refund:issue?amount_cents=2500&currencies=USD&merchant=url:shop.example/acme/orders";

  const widened = await attenuateOfflineProof(
    rootProof,
    rootAgentKey.privateKey,
    {
      scopes: ["mandate:refund:issue?amount_cents=50000&currencies=USD&merchant=url:shop.example/acme"],
      exp: now() + 1800,
      max_depth: 0,
      max_uses: 1,
    },
    { registry: REFUND_REGISTRY },
  );
  assert.equal(widened.ok, false);
  assert.equal(widened.code, "widened");
  console.log(`\n[2] Widening attempt ($500 > $100) rejected: ${widened.code}`);

  const attenuated = await attenuateOfflineProof(
    rootProof,
    rootAgentKey.privateKey,
    {
      scopes: [childScope],
      exp: now() + 1800,
      max_depth: 0,
      max_uses: 2,
      cnf: { jwk: billingAgentPub },
    },
    { registry: REFUND_REGISTRY },
  );
  assert.equal(attenuated.ok, true);
  const childProof = attenuated.proof;
  console.log("    Attenuated child Mandate ($25 USD, url:shop.example/acme/orders) minted (depth=1)");

  // 3. Executor Approval<Input> + handler guard (Tier 1 offline, zero network calls)
  const verifier = createMandateVerifier({
    registry: REFUND_REGISTRY,
    offline: { expectedRpId: RP_ID, expectedOrigin: `https://${RP_ID}`, enrolledRootKeys: [passkey.publicKeyJwk] },
    signUrl: ({ scope }) => `${SIGN_URL_BASE}?scope=${encodeURIComponent(scope)}`,
  });

  const decisions = [];
  const approval = createMandateApproval(mapRefundScope, verifier, {
    onDecision: (event) => decisions.push(event),
  });
  const issueRefund = guardMandateHandler(
    "refunds.issue",
    async (_ctx, rawInput, grant) => {
      const clean = stripCredentialFromInput(rawInput);
      return {
        refundId: `ref_${clean.orderId}`,
        amountCents: clean.amountCents,
        currency: clean.currency,
        verifiedTier: grant?.tier ?? "none",
        chainDigest: grant?.chainDigest ?? null,
      };
    },
    mapRefundScope,
    verifier,
  );

  const signal = new AbortController().signal;

  // 3a. In-scope refund ($18.50 USD) -> autonomous approval, zero click-prompt
  const inScopeInput = {
    orderId: "order_1042",
    amountCents: 1850,
    currency: "USD",
    merchant: "url:shop.example/acme/orders/eu",
    _mandate: childProof,
  };
  const d1 = await approval({ toolName: "refunds.issue", toolInput: inScopeInput, signal });
  assert.equal(d1, "approved");
  const executed = await issueRefund({ signal }, inScopeInput);
  assert.equal(executed.ok, true);
  console.log(`\n[3a] In-scope $18.50 USD refund -> ${d1} (chain=${executed.value.chainDigest})`);

  // 3b. Out-of-scope amount ($75 USD > $25 cap) -> denied with sign_url
  const overCap = await issueRefund(
    { signal },
    {
      orderId: "order_1043",
      amountCents: 7500,
      currency: "USD",
      merchant: "url:shop.example/acme/orders",
      _mandate: childProof,
    },
  );
  assert.equal(overCap.ok, false);
  assert.equal(overCap.code, "not_covered");
  assert.ok(overCap.sign_url?.startsWith(SIGN_URL_BASE));
  console.log(`[3b] Out-of-scope $75.00 USD refund -> ${overCap.code} (sign_url=${overCap.sign_url})`);

  // 3c. Disallowed currency (GBP not in {USD}) -> denied with sign_url
  const badCurrency = await issueRefund(
    { signal },
    {
      orderId: "order_1044",
      amountCents: 1000,
      currency: "GBP",
      merchant: "url:shop.example/acme/orders",
      _mandate: childProof,
    },
  );
  assert.equal(badCurrency.ok, false);
  assert.equal(badCurrency.code, "not_covered");
  console.log(`[3c] Disallowed GBP currency refund -> ${badCurrency.code}`);

  // 3d. 1-byte tampered WebAuthn signature -> fail closed, tamper: true, sign_url: null
  const tamperedProof = structuredClone(childProof);
  tamperedProof.root.webauthn.signature = tamperLastByte(tamperedProof.root.webauthn.signature);
  const tamperedDecision = await approval({
    toolName: "refunds.issue",
    toolInput: { ...inScopeInput, _mandate: tamperedProof },
    signal,
  });
  const lastEvent = decisions.at(-1);
  assert.equal(tamperedDecision, "denied");
  assert.equal(lastEvent?.result?.tamper, true);
  assert.equal(lastEvent?.result?.required.sign_url, null);
  console.log(`[3d] 1-byte tampered signature -> ${tamperedDecision} (code=${lastEvent.result.code}, sign_url=null)`);

  // 4. Tier 2 online Authority: single-use max_uses budget + JWKS stamp + instant revocation
  const authority = createMemoryAuthority({
    registry: REFUND_REGISTRY,
    rpId: RP_ID,
    origin: `https://${RP_ID}`,
    signUrlBase: SIGN_URL_BASE,
  });
  authority.registerPasskey(passkey.credentialId, passkey.publicKeyJwk);
  const onlineIat = now();
  const onlineReq = {
    request_id: "req_refund_online_01",
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
    scopes: ["mandate:refund:issue?amount_cents=5000&currencies=USD"],
    iat: onlineIat,
    exp: onlineIat + 3600,
    max_depth: 0,
    max_uses: 1,
  };
  const minted = await authority.mintRoot({
    request: onlineReq,
    assertion: await passkey.signChallengeContract(await rootRequestDigest(onlineReq)),
  });
  assert.equal(minted._tag, "minted");

  const onlineVerifier = createMandateVerifier({
    registry: REFUND_REGISTRY,
    online: { authority, verifyStamp: { enabled: true } },
    signUrl: ({ scope }) => `${SIGN_URL_BASE}?scope=${encodeURIComponent(scope)}`,
  });
  const onlineRefund = guardMandateHandler(
    "refunds.issue",
    async (_ctx, input, grant) => ({ orderId: input.orderId, stamp: grant?.stamp }),
    mapRefundScope,
    onlineVerifier,
    { session: "session:billing-worker-1" },
  );

  const firstSpend = await onlineRefund(
    { signal },
    { orderId: "order_2001", amountCents: 2000, currency: "USD", _mandate: minted.handle },
  );
  assert.equal(firstSpend.ok, true);
  const stampCheck = await verifyMandateStamp(firstSpend.value.stamp, await authority.jwks());
  assert.equal(stampCheck.verified, true);
  console.log(`\n[4a] Tier 2 online single-use spend -> granted (JWKS stamp kid=${stampCheck.kid})`);

  const secondSpend = await onlineRefund(
    { signal },
    { orderId: "order_2002", amountCents: 500, currency: "USD", _mandate: minted.handle },
  );
  assert.equal(secondSpend.ok, false);
  assert.equal(secondSpend.code, "exhausted");
  assert.ok(secondSpend.sign_url?.startsWith(SIGN_URL_BASE));
  console.log(`[4b] Second spend on max_uses=1 handle -> ${secondSpend.code} (sign_url emitted)`);

  // Instant revocation on a fresh handle
  const minted2 = await authority.mintRoot({
    request: onlineReq,
    assertion: await passkey.signChallengeContract(await rootRequestDigest(onlineReq)),
  });
  assert.equal(minted2._tag, "minted");
  await authority.revoke(minted2.mandate_id);
  const afterRevoke = await onlineRefund(
    { signal },
    { orderId: "order_2003", amountCents: 500, currency: "USD", _mandate: minted2.handle },
  );
  assert.equal(afterRevoke.ok, false);
  assert.equal(afterRevoke.code, "revoked");
  console.log(`[4c] Spend after instant revoke() -> ${afterRevoke.code} (sign_url=${afterRevoke.sign_url})`);

  console.log("\nALL EXECUTOR REFUNDS CHECKS PASSED.");
}

await main();
