/**
 * Generator for `vectors/card-jit-v1.json`: JIT card authorization and signed-receipt fixtures.
 * Uses fresh throwaway P-256 keys and checks every case with the shared runner before writing.
 */

import { writeFileSync } from "node:fs";
import {
  attenuateOfflineProof,
  exportPrivateJwk,
  exportPublicJwk,
  generateP256KeyPair,
  signCompactEs256Jws,
  type MandateOfflineProof,
} from "../packages/core/src/index.js";
import { createSoftAuthenticator } from "../packages/core/src/testing/index.js";
import * as payments from "../packages/payments/src/index.js";
import { runCardVectors } from "../tests/runtimes/card-vector-runner.mjs";

const NOW = 1_800_000_000;
const RP_ID = "cards.example";
const ORIGIN = "https://cards.example";
const { buildPaymentScope, PAYMENT_MANDATE_REGISTRY: registry } = payments;

const holder = await createSoftAuthenticator({ rpId: RP_ID, origin: ORIGIN, credentialId: "cred-card-holder" });
const stranger = await createSoftAuthenticator({ rpId: RP_ID, origin: ORIGIN, credentialId: "cred-card-stranger" });
const agent = await generateP256KeyPair();
const agentJwk = await exportPublicJwk(agent.publicKey);

const grocery = buildPaymentScope({ maxCents: 5000, currency: "USD", mcc: ["5411", "5499"], merchant: "card:12345/CORNERSHOP01" });
const terms = {
  request_id: "01J00000000000000000000901",
  iat: NOW - 60,
  exp: NOW + 86_400,
  max_depth: 1,
  max_uses: 10,
  scopes: [grocery],
  principal: { _tag: "member" as const, member_id: "mem_01J00000000000000000000001" },
  cnf: { jwk: agentJwk },
};
const proof = await holder.signRootProof(terms);
const expired = await holder.signRootProof({ ...terms, exp: NOW - 1 });
const unenrolled = await stranger.signRootProof(terms);
const attenuated = await attenuateOfflineProof(
  proof,
  await exportPrivateJwk(agent.privateKey),
  {
    scopes: [buildPaymentScope({ maxCents: 2000, currency: "USD", mcc: "5411", merchant: "card:12345/CORNERSHOP01" })],
    exp: NOW + 3600,
    max_depth: 0,
    max_uses: 5,
  },
  { now: NOW, expectedRpId: RP_ID, registry },
);
if (!attenuated.ok) throw new Error(`attenuation failed: ${attenuated.code}`);
const widened: MandateOfflineProof = { ...proof, root: { ...proof.root, request: { ...terms, max_uses: 99 } } };

const request = {
  authorizationId: "auth-1",
  amountCents: 1299,
  currency: "USD",
  mcc: "5411",
  merchant: "card:12345/CORNERSHOP01",
  merchantName: "Corner Shop",
};
const iso8583 = {
  mti: "0100",
  fields: {
    "3": "000000",
    "4": "000000001299",
    "7": "0115080000",
    "11": "000042",
    "18": "5411",
    "32": "12345",
    "42": "CORNERSHOP01   ",
    "43": "CORNER SHOP            SPRINGFIELD  ILUS",
    "49": "840",
  },
};
const approved = { approved: true, code: "approved", responseCode: "00" };
const declined = (code: string, responseCode: string) => ({ approved: false, code, responseCode });

const cases = [
  { id: "approve_root", proof, request, expect: { ...approved, statement: 'Approved 12.99 USD at "Corner Shop" (category 5411) on 2027-01-15T08:00:00Z, within the mandate\'s 50.00 USD limit. Funds are held until 2027-01-22T08:00:00Z.' } },
  { id: "approve_attenuated", proof: attenuated.proof, request, expect: approved },
  { id: "approve_iso8583", proof, request: iso8583, expect: approved },
  { id: "approve_exact_cap", proof, request: { ...request, amountCents: 5000 }, expect: approved },
  { id: "approve_retransmission", proof, prior: [request], request, expect: { ...approved, replayed: true } },
  { id: "over_cap", proof, request: { ...request, amountCents: 5001 }, expect: { ...declined("cap_exceeded", "61"), statement: 'Declined 50.01 USD at "Corner Shop" (category 5411) on 2027-01-15T08:00:00Z: it is over the mandate\'s spending limit.' } },
  { id: "over_cap_cumulative", proof, prior: [{ ...request, authorizationId: "auth-0", amountCents: 4000 }], request, expect: declined("cap_exceeded", "61") },
  { id: "wrong_mcc", proof, request: { ...request, mcc: "7995" }, expect: declined("mcc_not_allowed", "57") },
  { id: "wrong_merchant", proof, request: { ...request, merchant: "card:12345/OTHERSHOP" }, expect: declined("merchant_not_allowed", "57") },
  { id: "missing_merchant", proof, request: { ...request, merchant: undefined }, expect: declined("merchant_not_allowed", "57") },
  { id: "wrong_currency", proof, request: { ...request, currency: "EUR" }, expect: declined("currency_not_allowed", "57") },
  { id: "expired", proof: expired, request, expect: declined("expired", "54") },
  { id: "revoked_root", proof, revoked: true, request, expect: declined("revoked", "62") },
  { id: "revoked_root_retransmission", proof, prior: [request], revoked: true, request, expect: declined("revoked", "62") },
  { id: "root_key_not_enrolled", proof: unenrolled, request, expect: declined("root_key_not_enrolled", "05") },
  { id: "tampered_root_terms", proof: widened, request, expect: declined("challenge_mismatch", "05") },
  { id: "reused_authorization_id", proof, prior: [request], request: { ...request, amountCents: 1300 }, expect: declined("hold_conflict", "94") },
  { id: "iso8583_refund", proof, request: { ...iso8583, fields: { ...iso8583.fields, "3": "200000" } }, expect: declined("unsupported_transaction", "57") },
  { id: "malformed_amount", proof, request: { ...request, amountCents: 12.99 }, expect: declined("invalid_authorization_request", "30") },
];

// Receipt fixtures: one real receipt, the same receipt altered, and a validly signed lie.
const receiptPair = await generateP256KeyPair();
const publicKey = await exportPublicJwk(receiptPair.publicKey);
const sample = await payments
  .createCardAuthorizer({
    expectedRpId: RP_ID,
    expectedOrigin: ORIGIN,
    now: () => NOW,
    holds: payments.createMemorySpendHoldStore(),
    receiptKey: { kid: "receipt-1", privateKey: receiptPair.privateKey },
  })
  .authorize({ request: request as never, proof, enrolledPasskeys: [holder.publicKeyJwk] });
const verified = await payments.verifyCardReceipt(sample.receipt, publicKey);
if (!verified.ok || sample.receipt === null) throw new Error("sample receipt did not verify");
const typ = payments.CARD_RECEIPT_JWS_TYP;
const lie = { ...verified.receipt, statement: verified.receipt.statement.replace("12.99", "1.99") };
const otherJws = await signCompactEs256Jws({ ...verified.receipt, amount_cents: 1 }, receiptPair.privateKey, { typ });
const [header, , signature] = sample.receipt.split(".") as [string, string, string];
const receipts = [
  { id: "receipt_valid", jws: sample.receipt, expect: { ok: true, statement: verified.receipt.statement } },
  { id: "receipt_swapped_payload", jws: [header, otherJws.split(".")[1], signature].join("."), expect: { ok: false, code: "invalid_signature" } },
  { id: "receipt_statement_mismatch", jws: await signCompactEs256Jws(lie, receiptPair.privateKey, { typ }), expect: { ok: false, code: "malformed" } },
  { id: "receipt_wrong_type", jws: await signCompactEs256Jws({ ...verified.receipt }, receiptPair.privateKey, { typ: "JWT" }), expect: { ok: false, code: "unsupported_alg" } },
];

const suite = JSON.parse(
  JSON.stringify({
    version: "mandate-vectors/card-jit-v1",
    options: { now: NOW, expectedRpId: RP_ID, expectedOrigin: ORIGIN },
    enrolledPasskeys: [holder.publicKeyJwk],
    cases,
    receiptPublicKey: publicKey,
    receipts,
  }),
);
const summary = await runCardVectors(payments, suite);
if (summary.failures.length > 0) throw new Error(`card vectors: ${JSON.stringify(summary.failures, null, 2)}`);
writeFileSync("vectors/card-jit-v1.json", `${JSON.stringify(suite, null, 2)}\n`);
console.log(`Generated golden vectors: card=${cases.length}, receipts=${receipts.length}`);
