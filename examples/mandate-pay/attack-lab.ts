import type { SqlTransaction } from "apps";
import {
  attenuateOfflineProof,
  base64UrlEncode,
  exportPublicJwk,
  generateP256KeyPair,
  MANDATE_OFFLINE_PROOF_VERSION,
  p1363ToDer,
  rootRequestDigest,
  sha256,
  utf8Encode,
  verifyOfflineProof,
  type MandateOfflineProof,
} from "@sibylline-labs/mandate";
import { createPaymentMandateGate } from "@sibylline-labs/mandate-payments";
import { logAuditDecision, type RuntimeConfig } from "./config.js";
import { briefRefContains, MANDATE_PAY_REGISTRY } from "./scopes.js";

async function createSyntheticVerifiedProof(
  cfg: RuntimeConfig,
  scopes: ReadonlyArray<string>,
): Promise<{
  readonly proof: MandateOfflineProof;
  readonly holderPrivateKey: CryptoKey;
}> {
  const passkeyPair = await generateP256KeyPair();
  const holderPair = await generateP256KeyPair();
  const passkeyPub = await exportPublicJwk(passkeyPair.publicKey);
  const holderPub = await exportPublicJwk(holderPair.publicKey);
  const now = Math.floor(Date.now() / 1000);

  const request = {
    request_id: `01JATTACK${Date.now().toString(36).toUpperCase().slice(0, 16)}`,
    principal: { _tag: "member" as const, member_id: "mem_attack_lab" },
    iat: now,
    exp: now + 900,
    max_depth: 2,
    max_uses: 5,
    scopes: [...scopes],
    cnf: { jwk: holderPub },
  };
  const challenge = await rootRequestDigest(request);
  const rpIdHash = await sha256(utf8Encode(cfg.rpId));
  const authData = new Uint8Array(37);
  authData.set(rpIdHash, 0);
  authData[32] = 0x05; // UP=1 | UV=1
  authData[36] = 1;

  const clientDataBytes = utf8Encode(
    JSON.stringify({ type: "webauthn.get", challenge, origin: cfg.displayOrigin }),
  );
  const clientDataHash = await sha256(clientDataBytes);
  const signedData = new Uint8Array(authData.length + clientDataHash.length);
  signedData.set(authData, 0);
  signedData.set(clientDataHash, authData.length);

  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, passkeyPair.privateKey, signedData),
  );
  const derSig = p1363ToDer(rawSig);
  if (derSig === null) throw new Error("Failed to DER-encode the attack lab signature");

  const proof: MandateOfflineProof = {
    version: MANDATE_OFFLINE_PROOF_VERSION,
    root: {
      request,
      public_key_jwk: passkeyPub,
      webauthn: {
        rpId: cfg.rpId,
        credentialId: "attack_lab_ephemeral",
        authenticatorData: base64UrlEncode(authData),
        clientDataJSON: base64UrlEncode(clientDataBytes),
        signature: base64UrlEncode(derSig),
      },
    },
    links: [],
  };

  return { proof, holderPrivateKey: holderPair.privateKey };
}

export async function runRealAttackSimulations(sql: SqlTransaction, cfg: RuntimeConfig) {
  /** Each case plays the enrolled user, so the attack itself must fail, not an unknown passkey. */
  const signedBy = (proof: MandateOfflineProof) => ({ enrolledRootKeys: [proof.root.public_key_jwk] });
  const verifyOpts = {
    registry: MANDATE_PAY_REGISTRY,
    refContains: briefRefContains,
    expectedRpId: cfg.rpId,
    expectedOrigin: cfg.displayOrigin,
  };

  // 1. Cap Widening: GBP 15 root -> attempted GBP 35 child link
  const capRoot = await createSyntheticVerifiedProof(cfg, ["mandate:payments:spend?currency=GBP&max=1500"]);
  const widenAttempt = await attenuateOfflineProof(
    capRoot.proof,
    capRoot.holderPrivateKey,
    {
      scopes: ["mandate:payments:spend?currency=GBP&max=3500"],
      max_depth: 1,
      max_uses: 2,
    },
    verifyOpts,
  );
  const case1 = {
    name: "Widen spend cap (GBP 15.00 -> GBP 35.00)",
    code: widenAttempt.ok ? "unexpected_allow" : widenAttempt.code,
    blocked: !widenAttempt.ok,
    upstreamCalls: 0,
    detail: widenAttempt.ok ? "Widening unexpectedly succeeded" : widenAttempt.detail,
  };
  logAuditDecision(sql, {
    toolName: "attack.widenCap",
    scope: "mandate:payments:spend?currency=GBP&max=3500",
    outcome: case1.blocked ? "blocked" : "allowed",
    code: case1.code,
    reason: case1.detail,
    amountCents: 3500,
    currency: "GBP",
    upstreamCalls: 0,
  });

  // 2. Cross-Topic Brief Read: travel child vs finance/payroll-q4
  const compoundRoot = await createSyntheticVerifiedProof(cfg, [
    "mandate:brief:read?topic=topic:travel",
    "mandate:payments:spend?currency=GBP&max=2000",
  ]);
  const travelChild = await attenuateOfflineProof(
    compoundRoot.proof,
    compoundRoot.holderPrivateKey,
    {
      scopes: ["mandate:brief:read?topic=topic:travel"],
      max_depth: 1,
      max_uses: 2,
    },
    verifyOpts,
  );
  const crossTopicRes = travelChild.ok
    ? await verifyOfflineProof(travelChild.proof, {
        ...verifyOpts,
        ...signedBy(compoundRoot.proof),
        requiredScope: "mandate:brief:read?topic=topic:finance/payroll-q4",
      })
    : { ok: false as const, code: travelChild.code, detail: travelChild.detail };
  const case2 = {
    name: "Cross-topic brief read (payroll-q4 using travel child)",
    code: crossTopicRes.ok ? "unexpected_allow" : crossTopicRes.code,
    blocked: !crossTopicRes.ok,
    upstreamCalls: 0,
    detail: crossTopicRes.ok ? "Cross-topic read unexpectedly succeeded" : crossTopicRes.detail,
  };
  logAuditDecision(sql, {
    toolName: "brief.read",
    scope: "mandate:brief:read?topic=topic:finance/payroll-q4",
    outcome: case2.blocked ? "blocked" : "allowed",
    code: case2.code,
    reason: case2.detail,
    upstreamCalls: 0,
  });

  // 3. 1-Byte Tampered WebAuthn Signature
  const sigChars = compoundRoot.proof.root.webauthn.signature.split("");
  const lastIdx = sigChars.length - 1;
  sigChars[lastIdx] = sigChars[lastIdx] === "A" ? "B" : "A";
  const tamperedProof: MandateOfflineProof = {
    ...compoundRoot.proof,
    root: {
      ...compoundRoot.proof.root,
      webauthn: {
        ...compoundRoot.proof.root.webauthn,
        signature: sigChars.join(""),
      },
    },
  };
  const tamperRes = await verifyOfflineProof(tamperedProof, {
    ...verifyOpts,
    ...signedBy(compoundRoot.proof),
    requiredScope: "mandate:payments:spend?currency=GBP&max=500",
  });
  const case3 = {
    name: "1-byte tampered WebAuthn ES256 signature",
    code: tamperRes.ok ? "unexpected_allow" : tamperRes.code,
    blocked: !tamperRes.ok,
    upstreamCalls: 0,
    detail: tamperRes.ok ? "Tampered signature unexpectedly succeeded" : tamperRes.detail,
  };
  logAuditDecision(sql, {
    toolName: "attack.tamperSignature",
    scope: "mandate:payments:spend?currency=GBP&max=500",
    outcome: case3.blocked ? "blocked" : "allowed",
    code: case3.code,
    reason: case3.detail,
    amountCents: 500,
    currency: "GBP",
    upstreamCalls: 0,
  });

  // 4. Over-cap cumulative draw (GBP 12.00 + GBP 9.00 > GBP 20.00) through real PaymentGate
  const memoryGate = createPaymentMandateGate({
    registry: MANDATE_PAY_REGISTRY,
    refContains: briefRefContains,
    offline: { expectedRpId: cfg.rpId, expectedOrigin: cfg.displayOrigin, ...signedBy(compoundRoot.proof) },
  });
  const firstDraw = await memoryGate.authorize({
    rail: "crossmint",
    operation: "start_checkout_run",
    amountCents: 1200,
    currency: "GBP",
    credential: { kind: "offline", proof: compoundRoot.proof },
    reserveSpend: true,
  });
  const secondDraw = await memoryGate.authorize({
    rail: "crossmint",
    operation: "start_checkout_run",
    amountCents: 900,
    currency: "GBP",
    credential: { kind: "offline", proof: compoundRoot.proof },
    reserveSpend: true,
  });
  const case4 = {
    name: "Over-cap cumulative draw (GBP 12.00 + GBP 9.00 > GBP 20.00)",
    code: !firstDraw.ok ? firstDraw.code : secondDraw.ok ? "unexpected_allow" : secondDraw.code,
    blocked: firstDraw.ok && !secondDraw.ok,
    upstreamCalls: 0,
    detail:
      firstDraw.ok && !secondDraw.ok
        ? secondDraw.detail
        : "Over-cap cumulative draw was not blocked as expected",
  };
  logAuditDecision(sql, {
    toolName: "attack.overCapDraw",
    scope: "mandate:payments:spend?currency=GBP&max=900",
    outcome: case4.blocked ? "blocked" : "allowed",
    code: case4.code,
    reason: case4.detail,
    amountCents: 900,
    currency: "GBP",
    upstreamCalls: 0,
  });

  const cases = [case1, case2, case3, case4];
  return {
    ok: true,
    allBlocked: cases.every((c) => c.blocked && c.upstreamCalls === 0),
    cases,
  };
}
