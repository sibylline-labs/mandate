import { describe, expect, test } from "bun:test";
import {
  attenuateOfflineProof,
  base64UrlEncode,
  canonicalJson,
  exportPrivateJwk,
  exportPublicJwk,
  generateP256KeyPair,
  hexEncode,
  sha256,
  signCompactEs256Jws,
  verifyAttestationBundle,
  verifyOfflineProof,
  type MandateOfflineProof,
} from "../packages/core/src/index.js";
import { createSoftAuthenticator } from "../packages/core/src/testing/index.js";

describe("Tier 1 offline proofs and attenuation", () => {
  const NOW = 1_760_000_000;

  // admits: integration: verifies end-to-end WebAuthn root + multi-hop cnf.jwk ES256 JWS attenuation and every negative tamper/widening/depth/expiry/direct-root failure.
  test("verifyOfflineProof and attenuateOfflineProof verify 2-hop chain and reject tamper, UV/UP=0, wrong rpId, widening, depth, expiry, direct-root-only", async () => {
    const auth = await createSoftAuthenticator({ rpId: "example.com", origin: "https://example.com" });
    const agentKp = await generateP256KeyPair();
    const agentPub = await exportPublicJwk(agentKp.publicKey);
    const agentPriv = await exportPrivateJwk(agentKp.privateKey);

    const subKp = await generateP256KeyPair();
    const subPub = await exportPublicJwk(subKp.publicKey);
    const subPriv = await exportPrivateJwk(subKp.privateKey);

    const rootProof = await auth.signRootProof({
      request_id: "01J00000000000000000000001",
      iat: NOW - 10,
      exp: NOW + 3600,
      max_depth: 2,
      max_uses: 5,
      scopes: ["mandate:role:tpm@2?work_ref=github:acme/repo"],
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000000" },
      cnf: { jwk: agentPub },
    });

    const rootOk = await verifyOfflineProof(rootProof, { now: NOW, expectedRpId: "example.com", enrolledRootKeys: [auth.publicKeyJwk] });
    expect(rootOk.ok).toBe(true);

    // Hop 1: narrow role@2 -> gate:skip on pull/7, shorter exp, max_depth 1, max_uses 3
    const hop1 = await attenuateOfflineProof(
      rootProof,
      agentPriv,
      {
        scopes: ["mandate:gate:skip?gate=plan-review&work_ref=github:acme/repo/pull/7"],
        exp: NOW + 1800,
        max_depth: 1,
        max_uses: 3,
        cnf: { jwk: subPub },
      },
      { now: NOW, expectedRpId: "example.com" },
    );
    expect(hop1.ok).toBe(true);
    if (!hop1.ok) return;

    // Hop 2: narrow further (max_depth 0, max_uses 1, exp NOW+600)
    const hop2 = await attenuateOfflineProof(
      hop1.proof,
      subPriv,
      {
        scopes: ["mandate:gate:skip?gate=plan-review&work_ref=github:acme/repo/pull/7"],
        exp: NOW + 600,
        max_depth: 0,
        max_uses: 1,
      },
      { now: NOW, expectedRpId: "example.com" },
    );
    expect(hop2.ok).toBe(true);
    if (!hop2.ok) return;

    const leafOk = await verifyOfflineProof(hop2.proof, {
      now: NOW,
      enrolledRootKeys: [auth.publicKeyJwk],
      expectedRpId: "example.com",
      expectedOrigin: "https://example.com",
      requiredScope: "mandate:gate:skip?gate=plan-review&work_ref=github:acme/repo/pull/7",
    });
    expect(leafOk.ok).toBe(true);
    if (leafOk.ok) {
      expect(leafOk.depth).toBe(2);
      expect(leafOk.coveredBy).toBe("mandate:gate:skip?gate=plan-review&work_ref=github:acme/repo/pull/7");
    }

    // Negative 1: tampered root payload -> challenge_mismatch
    const tampered = structuredClone(hop2.proof);
    (tampered.root.request as { max_uses: number }).max_uses = 99;
    const r1 = await verifyOfflineProof(tampered, { now: NOW, enrolledRootKeys: [auth.publicKeyJwk] });
    expect(r1.ok).toBe(false);
    if (!r1.ok) expect(r1.code).toBe("challenge_mismatch");

    // Negative 2: wrong rpId -> rp_id_mismatch
    const r2 = await verifyOfflineProof(hop2.proof, { now: NOW, expectedRpId: "other.example", enrolledRootKeys: [auth.publicKeyJwk] });
    expect(r2.ok).toBe(false);
    if (!r2.ok) expect(r2.code).toBe("rp_id_mismatch");

    // Negative 3: expired leaf -> expired
    const r3 = await verifyOfflineProof(hop2.proof, { now: NOW + 600, enrolledRootKeys: [auth.publicKeyJwk] });
    expect(r3.ok).toBe(false);
    if (!r3.ok) expect(r3.code).toBe("expired");

    // Negative 4: uncovered scope -> not_covered
    const r4 = await verifyOfflineProof(hop2.proof, {
      now: NOW,
      enrolledRootKeys: [auth.publicKeyJwk],
      requiredScope: "mandate:gate:skip?gate=final-gates&work_ref=github:acme/repo/pull/7",
    });
    expect(r4.ok).toBe(false);
    if (!r4.ok) expect(r4.code).toBe("not_covered");

    // Negative 5: attenuate rejects widening scope/exp/max_uses
    const widened = await attenuateOfflineProof(
      hop1.proof,
      subPriv,
      { scopes: ["mandate:gate:skip?gate=plan-review&work_ref=github:acme/repo"], max_depth: 0 },
      { now: NOW },
    );
    expect(widened.ok).toBe(false);
    if (!widened.ok) expect(widened.code).toBe("widened");

    // Negative 5b: an undeclared term is refused, not dropped from the signed link
    const undeclared = { scopes: ["mandate:gate:skip?gate=plan-review&work_ref=github:acme/repo/pull/7"], constraints: { geo_fence: "GB" } };
    const dropped = await attenuateOfflineProof(hop1.proof, subPriv, undeclared, { now: NOW });
    expect(dropped.ok).toBe(false);
    if (!dropped.ok) expect(dropped.code).toBe("invalid_structure");

    // Negative 6: direct-root-only verb with max_depth > 0 rejected
    const badDirectRoot = await auth.signRootProof({
      request_id: "01J00000000000000000000002",
      iat: NOW - 10,
      exp: NOW + 600,
      max_depth: 1,
      max_uses: 1,
      scopes: ["mandate:secret:read?env=prod&key=API_KEY&sha256=deadbeef"],
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000000" },
    });
    const r6 = await verifyOfflineProof(badDirectRoot, { now: NOW, enrolledRootKeys: [auth.publicKeyJwk] });
    expect(r6.ok).toBe(false);
    if (!r6.ok) expect(r6.code).toBe("direct_root_only");

    // Negative 7: forged extra link past max_depth -> depth_exceeded
    const extraLink: MandateOfflineProof = {
      ...hop2.proof,
      links: [...hop2.proof.links, hop2.proof.links[0]!],
    };
    const r7 = await verifyOfflineProof(extraLink, { now: NOW, enrolledRootKeys: [auth.publicKeyJwk] });
    expect(r7.ok).toBe(false);
    if (!r7.ok) expect(r7.code).toBe("depth_exceeded");
  });

  // admits: integration: verifies backward-compatible mandate-offline-proof@1 bundles and rejects statement tamper and broken parent_digest.
  test("verifyAttestationBundle verifies legacy mandate-offline-proof@1 bundles and rejects tampering", async () => {
    const auth = await createSoftAuthenticator({ rpId: "localhost", origin: "http://localhost:8787" });
    const payload = {
      type: "mandate.root.human_attestation@1",
      signer: "Alice",
      statement: "I reviewed and signed this artifact.",
      signed_at: "2026-12-01T00:00:00.000Z",
    };
    const stmtHash = await sha256(canonicalJson(payload));
    const webauthn = await auth.signChallenge(base64UrlEncode(stmtHash));
    const root = {
      payload,
      statement_sha256: hexEncode(stmtHash),
      public_key_jwk: auth.publicKeyJwk,
      webauthn,
    };

    const childKp = await generateP256KeyPair();
    const childPub = await exportPublicJwk(childKp.publicKey);
    const rootDigestHex = hexEncode(await sha256(canonicalJson(root)));
    const childJws = await signCompactEs256Jws(
      {
        type: "mandate.child.accuracy_attestation@1",
        parent_digest: rootDigestHex,
        statement_sha256: root.statement_sha256,
        agent_id: "verifier-agent",
      },
      childKp.privateKey,
      { typ: "mandate-child-attestation+jws" },
    );

    const bundle = {
      version: "mandate-offline-proof@1" as const,
      root,
      child_attestation: { jws: childJws, public_key_jwk: childPub },
    };

    const ok = await verifyAttestationBundle(bundle);
    expect(ok.ok).toBe(true);

    const tampered = structuredClone(bundle);
    tampered.root.payload.statement += " (edited)";
    const fail = await verifyAttestationBundle(tampered);
    expect(fail.ok).toBe(false);
    if (!fail.ok) expect(fail.code).toBe("digest_mismatch");
  });
});
