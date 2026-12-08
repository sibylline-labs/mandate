/**
 * Deterministic generator for language-agnostic golden test vectors under `vectors/`.
 * Uses fresh P-256 test keys and writes pure JSON fixtures verifiable by any Mandate v1 implementation.
 */

import { mkdirSync, writeFileSync } from "node:fs";
import {
  attenuateOfflineProof,
  base64UrlDecode,
  base64UrlEncode,
  canonicalJson,
  computeArgvSha256,
  exportPrivateJwk,
  exportPublicJwk,
  generateP256KeyPair,
  hexEncode,
  MANDATE_LINK_JWS_TYP,
  mandateStampOf,
  rootRequestDigest,
  sha256,
  sha256Base64Url,
  signCompactEs256Jws,
  utf8Encode,
  verifyAttestationBundle,
  verifyMandateStamp,
  verifyOfflineProof,
  type MandateOfflineProof,
  type MandateRegistry,
} from "../packages/core/src/index.js";
import { createMemoryAuthority, createSoftAuthenticator } from "../packages/core/src/testing/index.js";

const NOW = 1_760_000_000;
const RP_ID = "mandate.example";
const ORIGIN = "https://mandate.example";

const CUSTOM_REGISTRY: MandateRegistry = {
  "pay:transfer": {
    params: {
      amount: { type: "int", required: true, min: 0, max: 1_000_000 },
      currency: { type: "enum", required: true, values: ["USD", "EUR"] },
      window: { type: "timestamp", required: false },
      rails: { type: "set", required: false, values: ["ach", "sepa", "wire"] },
      tier: { type: "level", required: false, values: ["low", "medium", "high"] },
      target: { type: "ref", required: false },
    },
    role_eligible: false,
    enforcement_locus: "server",
    move_grace: null,
    internal: false,
    defaults: {},
    template: "Transfer up to {amount} {currency}",
  },
};

function flipSignatureByte(b64u: string, index: number): string {
  const bytes = base64UrlDecode(b64u);
  if (bytes === null || bytes.length === 0) {
    throw new Error("Expected canonical non-empty base64url signature");
  }
  const mutated = new Uint8Array(bytes);
  const pos = index < 0 ? mutated.length + index : index;
  mutated[pos] = mutated[pos]! ^ 0x01;
  return base64UrlEncode(mutated);
}

function flipSignatureTail(jws: string): string {
  const parts = jws.split(".");
  parts[2] = flipSignatureByte(parts[2]!, 0);
  return parts.join(".");
}

async function generateOfflineVectors() {
  const auth = await createSoftAuthenticator({ rpId: RP_ID, origin: ORIGIN, credentialId: "cred-vector-root-1" });
  const agentKp = await generateP256KeyPair();
  const agentPub = await exportPublicJwk(agentKp.publicKey);
  const agentPriv = await exportPrivateJwk(agentKp.privateKey);
  const subKp = await generateP256KeyPair();
  const subPub = await exportPublicJwk(subKp.publicKey);
  const subPriv = await exportPrivateJwk(subKp.privateKey);

  // Base valid root (role:tpm@2, max_depth 2)
  const rootBase = await auth.signRootProof({
    request_id: "01J00000000000000000000101",
    iat: NOW - 30,
    exp: NOW + 3600,
    max_depth: 2,
    max_uses: 10,
    scopes: ["mandate:role:tpm@2?work_ref=github:acme/repo"],
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
    cnf: { jwk: agentPub },
  });

  // 1-hop attenuated proof
  const hop1Res = await attenuateOfflineProof(
    rootBase,
    agentPriv,
    {
      scopes: ["mandate:gate:skip?gate=plan-review&work_ref=github:acme/repo/pull/7"],
      exp: NOW + 1800,
      max_depth: 1,
      max_uses: 3,
      cnf: { jwk: subPub },
    },
    { now: NOW, expectedRpId: RP_ID },
  );
  if (!hop1Res.ok) throw new Error(`hop1 failed: ${hop1Res.code}`);

  // 2-hop chain with sr:us:mandate: alias on root and mandate: on leaf
  const latticeRoot = await auth.signRootProof({
    request_id: "01J00000000000000000000102",
    iat: NOW - 30,
    exp: NOW + 3600,
    max_depth: 2,
    max_uses: 5,
    scopes: ["sr:us:mandate:file:write?max_bytes=4096&path=path:src/core"],
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
    cnf: { jwk: agentPub },
  });
  const latHop1 = await attenuateOfflineProof(
    latticeRoot,
    agentPriv,
    {
      scopes: ["mandate:file:write?max_bytes=2048&path=path:src/core/scope"],
      exp: NOW + 1800,
      max_depth: 1,
      max_uses: 3,
      cnf: { jwk: subPub },
    },
    { now: NOW, expectedRpId: RP_ID },
  );
  if (!latHop1.ok) throw new Error(`latHop1 failed: ${latHop1.code}`);
  const latHop2 = await attenuateOfflineProof(
    latHop1.proof,
    subPriv,
    {
      scopes: ["mandate:file:write?max_bytes=1024&path=path:src/core/scope/narrows.ts"],
      exp: NOW + 600,
      max_depth: 0,
      max_uses: 1,
    },
    { now: NOW, expectedRpId: RP_ID },
  );
  if (!latHop2.ok) throw new Error(`latHop2 failed: ${latHop2.code}`);

  // Exec argv_sha256 pinned proof
  const execHash = await computeArgvSha256(["git", "status", "--short"]);
  const execProof = await auth.signRootProof({
    request_id: "01J00000000000000000000103",
    iat: NOW - 10,
    exp: NOW + 900,
    max_depth: 0,
    max_uses: 1,
    scopes: [`mandate:exec:run?argv_sha256=${execHash}`],
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
  });

  // Negative fixtures
  const tamperedPayload = structuredClone(rootBase);
  (tamperedPayload.root.request as { max_uses: number }).max_uses = 99;

  const noUp = await auth.signRootProof(rootBase.root.request, { flags: 0x04 }); // UP=0, UV=1
  const noUv = await auth.signRootProof(rootBase.root.request, { flags: 0x01 }); // UP=1, UV=0
  const wrongRp = await auth.signRootProof(rootBase.root.request, { rpId: "evil.example" });
  const wrongType = await auth.signRootProof(rootBase.root.request, { type: "webauthn.create" });
  const wrongOrigin = await auth.signRootProof(rootBase.root.request, { origin: "https://evil.example" });

  const tamperedWaSig: MandateOfflineProof = {
    ...rootBase,
    root: {
      ...rootBase.root,
      webauthn: {
        ...rootBase.root.webauthn,
        signature: flipSignatureByte(rootBase.root.webauthn.signature, -1),
      },
    },
  };

  const rootDigest = await rootRequestDigest(rootBase.root.request);

  async function makeBadLinkProof(payload: Record<string, unknown>, opts?: { algNone?: boolean; tamperSig?: boolean; base?: MandateOfflineProof }) {
    const base = opts?.base ?? rootBase;
    let jws = await signCompactEs256Jws(payload, agentKp.privateKey, { typ: MANDATE_LINK_JWS_TYP });
    if (opts?.algNone) {
      const parts = jws.split(".");
      const hdr = base64UrlEncode(utf8Encode(canonicalJson({ alg: "none", typ: MANDATE_LINK_JWS_TYP })));
      jws = `${hdr}.${parts[1]}.${parts[2]}`;
    }
    if (opts?.tamperSig) jws = flipSignatureTail(jws);
    return { ...base, links: [jws] };
  }

  const widenedScopeProof = await makeBadLinkProof({
    parent_digest: rootDigest,
    iat: NOW,
    exp: NOW + 1800,
    max_depth: 1,
    max_uses: 5,
    scopes: ["mandate:gate:lower_impact?impact=U1&work_ref=github:acme/repo"], // not in role@2
  });

  const widenedExpProof = await makeBadLinkProof({
    parent_digest: rootDigest,
    iat: NOW,
    exp: NOW + 7200, // > root exp
    max_depth: 1,
    max_uses: 5,
    scopes: ["mandate:work:admin?work_ref=github:acme/repo"],
  });

  const widenedUsesProof = await makeBadLinkProof({
    parent_digest: rootDigest,
    iat: NOW,
    exp: NOW + 1800,
    max_depth: 1,
    max_uses: 11, // > root max_uses 10
    scopes: ["mandate:work:admin?work_ref=github:acme/repo"],
  });

  const widenedDepthProof = await makeBadLinkProof({
    parent_digest: rootDigest,
    iat: NOW,
    exp: NOW + 1800,
    max_depth: 2, // not strictly < root max_depth 2
    max_uses: 5,
    scopes: ["mandate:work:admin?work_ref=github:acme/repo"],
  });

  const brokenParentDigestProof = await makeBadLinkProof({
    parent_digest: await sha256Base64Url("not-the-parent"),
    iat: NOW,
    exp: NOW + 1800,
    max_depth: 1,
    max_uses: 5,
    scopes: ["mandate:work:admin?work_ref=github:acme/repo"],
  });

  const tamperedChildJws = await makeBadLinkProof(
    {
      parent_digest: rootDigest,
      iat: NOW,
      exp: NOW + 1800,
      max_depth: 1,
      max_uses: 5,
      scopes: ["mandate:work:admin?work_ref=github:acme/repo"],
    },
    { tamperSig: true },
  );

  const algNoneChildJws = await makeBadLinkProof(
    {
      parent_digest: rootDigest,
      iat: NOW,
      exp: NOW + 1800,
      max_depth: 1,
      max_uses: 5,
      scopes: ["mandate:work:admin?work_ref=github:acme/repo"],
    },
    { algNone: true },
  );

  const depthExceededProof: MandateOfflineProof = {
    ...latHop2.proof,
    links: [...latHop2.proof.links, latHop2.proof.links[0]!],
  };

  const directRootDelegated = await auth.signRootProof({
    request_id: "01J00000000000000000000104",
    iat: NOW - 10,
    exp: NOW + 600,
    max_depth: 1,
    max_uses: 1,
    scopes: ["mandate:secret:read?env=prod&key=API_KEY&sha256=deadbeef"],
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
  });

  const noCnfRoot = await auth.signRootProof({
    request_id: "01J00000000000000000000105",
    iat: NOW - 10,
    exp: NOW + 3600,
    max_depth: 1,
    max_uses: 5,
    scopes: ["mandate:work:admin?work_ref=github:acme/repo"],
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
  });
  const missingCnfProof = await makeBadLinkProof(
    {
      parent_digest: await rootRequestDigest(noCnfRoot.root.request),
      iat: NOW,
      exp: NOW + 1800,
      max_depth: 0,
      max_uses: 1,
      scopes: ["mandate:work:admin?work_ref=github:acme/repo"],
    },
    { base: noCnfRoot },
  );

  const cases = [
    {
      id: "valid_root_only_der",
      proof: rootBase,
      options: { now: NOW, expectedRpId: RP_ID, expectedOrigin: ORIGIN, requiredScope: "mandate:work:admin?work_ref=github:acme/repo/pull/1" },
      expect: { ok: true, depth: 0 },
    },
    {
      id: "valid_one_hop_attenuated",
      proof: hop1Res.proof,
      options: { now: NOW, expectedRpId: RP_ID, expectedOrigin: ORIGIN, requiredScope: "mandate:gate:skip?gate=plan-review&work_ref=github:acme/repo/pull/7" },
      expect: { ok: true, depth: 1 },
    },
    {
      id: "valid_two_hop_chain_lattice_dual_scheme",
      proof: latHop2.proof,
      options: { now: NOW, expectedRpId: RP_ID, requiredScope: "mandate:file:write?max_bytes=512&path=path:src/core/scope/narrows.ts" },
      expect: { ok: true, depth: 2 },
    },
    {
      id: "valid_exec_argv_pin",
      proof: execProof,
      options: { now: NOW, expectedRpId: RP_ID, requiredScope: `mandate:exec:run?argv_sha256=${execHash}` },
      expect: { ok: true, depth: 0 },
    },
    { id: "tampered_root_payload", proof: tamperedPayload, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "challenge_mismatch" } },
    { id: "invalid_up_flag_zero", proof: noUp, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "user_presence_required" } },
    { id: "invalid_uv_flag_zero", proof: noUv, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "user_verification_required" } },
    { id: "wrong_rp_id_hash", proof: wrongRp, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "rp_id_mismatch" } },
    { id: "wrong_client_data_type", proof: wrongType, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "invalid_client_data_type" } },
    { id: "wrong_origin", proof: wrongOrigin, options: { now: NOW, expectedRpId: RP_ID, expectedOrigin: ORIGIN }, expect: { ok: false, code: "origin_mismatch" } },
    { id: "tampered_webauthn_signature", proof: tamperedWaSig, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "invalid_signature" } },
    { id: "expired_root", proof: rootBase, options: { now: NOW + 3600, expectedRpId: RP_ID }, expect: { ok: false, code: "expired" } },
    { id: "expired_leaf_link", proof: latHop2.proof, options: { now: NOW + 600, expectedRpId: RP_ID }, expect: { ok: false, code: "expired" } },
    { id: "widened_scope_param", proof: widenedScopeProof, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "widened" } },
    { id: "widened_exp", proof: widenedExpProof, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "widened" } },
    { id: "widened_max_uses", proof: widenedUsesProof, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "widened" } },
    { id: "widened_max_depth", proof: widenedDepthProof, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "widened" } },
    { id: "depth_exceeded", proof: depthExceededProof, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "depth_exceeded" } },
    { id: "broken_parent_digest", proof: brokenParentDigestProof, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "chain_link_broken" } },
    { id: "tampered_child_jws_signature", proof: tamperedChildJws, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "invalid_signature" } },
    { id: "child_jws_alg_none", proof: algNoneChildJws, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "unsupported_alg" } },
    { id: "direct_root_only_delegated", proof: directRootDelegated, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "direct_root_only" } },
    {
      id: "uncovered_required_scope",
      proof: hop1Res.proof,
      options: { now: NOW, expectedRpId: RP_ID, requiredScope: "mandate:gate:skip?gate=final-gates&work_ref=github:acme/repo/pull/7" },
      expect: { ok: false, code: "not_covered" },
    },
    { id: "missing_cnf_jwk_on_delegation", proof: missingCnfProof, options: { now: NOW, expectedRpId: RP_ID }, expect: { ok: false, code: "missing_cnf_jwk" } },
  ];

  // Self-verify every generated case before saving
  for (const c of cases) {
    const res = await verifyOfflineProof(c.proof, c.options);
    if (res.ok !== c.expect.ok || (!res.ok && res.code !== c.expect.code)) {
      throw new Error(`Vector ${c.id} mismatch: got ${JSON.stringify(res)}, expected ${JSON.stringify(c.expect)}`);
    }
  }
  return { version: "mandate-vectors/offline-v1", cases };
}

function generateNarrowsVectors() {
  const fullParent =
    "mandate:pay:transfer?amount=500&currency=USD&rails=ach,wire&target=url:bank.example/v1&tier=medium&window=2026-01-01T00:00:00Z/2026-12-31T23:59:59Z";
  const fullChild =
    "mandate:pay:transfer?amount=250&currency=USD&rails=ach&target=url:bank.example/v1/ach&tier=low&window=2026-06-01T00:00:00Z/2026-06-30T23:59:59Z";
  return {
    version: "mandate-vectors/narrows-v1",
    registry: CUSTOM_REGISTRY,
    cases: [
      { id: "narrow_all_six_types", useCustomRegistry: true, parents: [fullParent], child: fullChild, expect: true },
      { id: "widen_int", useCustomRegistry: true, parents: [fullParent], child: fullChild.replace("amount=250", "amount=501"), expect: false },
      { id: "widen_enum", useCustomRegistry: true, parents: [fullParent], child: fullChild.replace("currency=USD", "currency=EUR"), expect: false },
      { id: "widen_set", useCustomRegistry: true, parents: [fullParent], child: fullChild.replace("rails=ach", "rails=ach,sepa"), expect: false },
      { id: "widen_level", useCustomRegistry: true, parents: [fullParent], child: fullChild.replace("tier=low", "tier=high"), expect: false },
      { id: "widen_timestamp", useCustomRegistry: true, parents: [fullParent], child: fullChild.replace("2026-06-30T23:59:59Z", "2027-01-01T00:00:00Z"), expect: false },
      { id: "widen_ref_prefix", useCustomRegistry: true, parents: [fullParent], child: fullChild.replace("url:bank.example/v1/ach", "url:bank.example/v10/ach"), expect: false },
      {
        id: "no_cross_scope_merging",
        useCustomRegistry: true,
        parents: [
          "mandate:pay:transfer?amount=500&currency=USD&tier=medium",
          "mandate:pay:transfer?amount=200&currency=USD&tier=high",
        ],
        child: "mandate:pay:transfer?amount=300&currency=USD&tier=high",
        expect: false,
      },
      {
        id: "ordering_independent_covering_scope",
        useCustomRegistry: true,
        parents: [
          "mandate:pay:transfer?amount=500&currency=USD&tier=medium",
          "mandate:pay:transfer?amount=200&currency=USD&tier=high",
        ],
        child: "mandate:pay:transfer?amount=150&currency=USD&tier=medium",
        expect: true,
        expectCovering: "mandate:pay:transfer?amount=200&currency=USD&tier=high",
      },
      {
        id: "dual_scheme_role_narrowing",
        useCustomRegistry: false,
        parents: ["sr:us:mandate:role:tpm@2?work_ref=github:acme/repo"],
        child: "mandate:gate:skip?gate=plan-review&work_ref=github:acme/repo/pull/9",
        expect: true,
      },
      {
        id: "reject_unsorted_params",
        useCustomRegistry: true,
        parents: [fullParent],
        child: "mandate:pay:transfer?currency=USD&amount=100",
        expect: false,
      },
      {
        id: "reject_wildcard",
        useCustomRegistry: false,
        parents: ["mandate:gate:skip?gate=*&work_ref=github:acme/repo"],
        child: "mandate:gate:skip?gate=plan-review&work_ref=github:acme/repo",
        expect: false,
      },
    ],
  };
}

async function generateStampVectors() {
  const authority = createMemoryAuthority({ now: () => NOW });
  const auth = await createSoftAuthenticator({ rpId: RP_ID, origin: ORIGIN });
  authority.registerPasskey(auth.credentialId, auth.publicKeyJwk);
  const req = {
    request_id: "01J00000000000000000000201",
    iat: NOW - 5,
    exp: NOW + 600,
    max_depth: 0,
    max_uses: 2,
    scopes: ["mandate:work:admin?work_ref=github:acme/repo"],
    principal: { _tag: "member" as const, member_id: "mem_01J00000000000000000000001" },
  };
  const minted = await authority.mintRoot({
    request: req,
    assertion: await auth.signChallengeContract(await rootRequestDigest(req)),
  });
  if (minted._tag !== "minted") throw new Error("stamp mint failed");
  const used = await authority.use({
    handle: minted.handle,
    session: "ses_vector",
    scope: "mandate:work:admin?work_ref=github:acme/repo/pull/1",
  });
  if (used._tag !== "granted") throw new Error("stamp use failed");
  const stamp = mandateStampOf(used);
  const jwks = await authority.jwks();

  const cases = [
    {
      id: "valid_stamp",
      stamp,
      jwks,
      options: { expectedOrgId: authority.orgId, expectedIssuer: authority.issuer, requireOrgId: true, requireIssuer: true },
      expect: { verified: true },
    },
    { id: "jwks_unavailable", stamp, jwks: null, options: {}, expect: { verified: false, reason: "jwks_unavailable" } },
    { id: "unknown_key", stamp, jwks: { keys: [] }, options: {}, expect: { verified: false, reason: "unknown_key" } },
    { id: "malformed_jws", stamp: { ...stamp, attestation: "not-a-jws" }, jwks, options: {}, expect: { verified: false, reason: "malformed" } },
    { id: "bad_signature", stamp: { ...stamp, attestation: flipSignatureTail(stamp.attestation) }, jwks, options: {}, expect: { verified: false, reason: "bad_signature" } },
    { id: "scope_mismatch", stamp: { ...stamp, scope: "mandate:work:admin?work_ref=github:acme/other" }, jwks, options: {}, expect: { verified: false, reason: "stamp_mismatch" } },
    { id: "org_id_mismatch", stamp, jwks, options: { expectedOrgId: "org_01J99999999999999999999999" }, expect: { verified: false, reason: "stamp_mismatch" } },
    { id: "issuer_mismatch", stamp, jwks, options: { expectedIssuer: "https://other.mandate.test" }, expect: { verified: false, reason: "stamp_mismatch" } },
  ];

  for (const c of cases) {
    const res = await verifyMandateStamp(c.stamp, c.jwks, c.options);
    if (res.verified !== c.expect.verified || (!res.verified && res.reason !== c.expect.reason)) {
      throw new Error(`Stamp vector ${c.id} mismatch: ${JSON.stringify(res)}`);
    }
  }
  return { version: "mandate-vectors/stamp-v1", cases };
}

async function generateLegacyAttestationVectors() {
  const auth = await createSoftAuthenticator({ rpId: "localhost", origin: "http://localhost:8787", credentialId: "cred-legacy-1" });
  const payload = {
    type: "mandate.root.human_attestation@1",
    signer: "Jane Doe",
    context: "Open Standard Conformance",
    statement: "I reviewed and signed this test artifact.",
    signed_at: "2026-12-01T00:00:00.000Z",
  };
  const stmtHash = await sha256(canonicalJson(payload));
  const root = {
    payload,
    statement_sha256: hexEncode(stmtHash),
    public_key_jwk: auth.publicKeyJwk,
    webauthn: await auth.signChallenge(base64UrlEncode(stmtHash)),
  };

  const childKp = await generateP256KeyPair();
  const childPub = await exportPublicJwk(childKp.publicKey);
  const rootDigestHex = hexEncode(await sha256(canonicalJson(root)));
  const childJws = await signCompactEs256Jws(
    {
      type: "mandate.child.accuracy_attestation@1",
      parent_digest: rootDigestHex,
      statement_sha256: root.statement_sha256,
      agent_id: "conformance-agent",
    },
    childKp.privateKey,
    { typ: "mandate-child-attestation+jws" },
  );

  const validBundle = {
    version: "mandate-offline-proof@1" as const,
    root,
    child_attestation: { jws: childJws, public_key_jwk: childPub },
  };

  const tamperedStmt = structuredClone(validBundle);
  tamperedStmt.root.payload.statement += " (mutated)";

  const noUvRoot = {
    ...root,
    webauthn: await auth.signChallenge(base64UrlEncode(stmtHash), { flags: 0x01 }),
  };
  const noUvBundle = { version: "mandate-offline-proof@1" as const, root: noUvRoot };

  const tamperedChild = structuredClone(validBundle);
  tamperedChild.child_attestation.jws = flipSignatureTail(tamperedChild.child_attestation.jws);

  const brokenParent = {
    ...validBundle,
    root: {
      ...validBundle.root,
      webauthn: {
        ...validBundle.root.webauthn,
        credentialId: "other-cred",
      },
    },
  };

  const cases = [
    { id: "valid_legacy_root_and_child", bundle: validBundle, expect: { ok: true } },
    { id: "tampered_statement", bundle: tamperedStmt, expect: { ok: false, code: "digest_mismatch" } },
    { id: "missing_uv_flag", bundle: noUvBundle, expect: { ok: false, code: "user_verification_required" } },
    { id: "tampered_child_jws", bundle: tamperedChild, expect: { ok: false, code: "invalid_signature" } },
    { id: "broken_parent_digest", bundle: brokenParent, expect: { ok: false, code: "chain_link_broken" } },
  ];

  for (const c of cases) {
    const res = await verifyAttestationBundle(c.bundle);
    if (res.ok !== c.expect.ok || (!res.ok && res.code !== c.expect.code)) {
      throw new Error(`Legacy vector ${c.id} mismatch: ${JSON.stringify(res)}`);
    }
  }
  return { version: "mandate-vectors/legacy-attestation-v1", cases };
}

mkdirSync("vectors", { recursive: true });
const offline = await generateOfflineVectors();
const narrowsVec = generateNarrowsVectors();
const stamp = await generateStampVectors();
const legacy = await generateLegacyAttestationVectors();

writeFileSync("vectors/offline-v1.json", `${JSON.stringify(offline, null, 2)}\n`);
writeFileSync("vectors/narrows-v1.json", `${JSON.stringify(narrowsVec, null, 2)}\n`);
writeFileSync("vectors/stamp-v1.json", `${JSON.stringify(stamp, null, 2)}\n`);
writeFileSync("vectors/legacy-attestation-v1.json", `${JSON.stringify(legacy, null, 2)}\n`);

console.log(
  `Generated golden vectors: offline=${offline.cases.length}, narrows=${narrowsVec.cases.length}, stamp=${stamp.cases.length}, legacy=${legacy.cases.length}`,
);
