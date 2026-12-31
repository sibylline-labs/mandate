import { describe, expect, test } from "bun:test";
import {
  attenuateOfflineProof,
  base64UrlDecode,
  base64UrlEncode,
  canonicalJson,
  CORE_MANDATE_REGISTRY,
  createMemoryReplayStore,
  defaultHttpScopeMapper,
  exportPrivateJwk,
  exportPublicJwk,
  generateP256KeyPair,
  MANDATE_POP_HEADER,
  MANDATE_POP_JWS_TYP,
  MANDATE_PROOF_HEADER,
  signCompactEs256Jws,
  signHttpRequest,
  utf8Encode,
  verifyHttpRequest,
} from "../packages/core/src/core/index.js";
import { createSoftAuthenticator } from "../packages/core/src/testing/index.js";

const NOW = 1_760_000_000;
const RP_ID = "mandate.example";
const WEBAUTHN_ORIGIN = "https://mandate.example";

function flipJwsSignatureByte(jws: string): string {
  const parts = jws.split(".");
  const bytes = base64UrlDecode(parts[2]!)!;
  const mutated = new Uint8Array(bytes);
  mutated[0] = mutated[0]! ^ 0x01;
  parts[2] = base64UrlEncode(mutated);
  return parts.join(".");
}

describe("HTTP Request Proof-of-Possession (core/http)", () => {
  // admits: algorithmic: verifies HTTP PoP ES256 binding, body hashing, freshness windows, replay refusal, and fail-closed refusal branches in pure WebCrypto.
  test("signHttpRequest and verifyHttpRequest verify root and attenuated Fetch Requests and refuse every tamper/replay/scope/freshness attack", async () => {
    const auth = await createSoftAuthenticator({ rpId: RP_ID, origin: WEBAUTHN_ORIGIN });
    const enrolledRootKeys = [auth.publicKeyJwk];
    const rootHolder = await generateP256KeyPair();
    const leafHolder = await generateP256KeyPair();
    const attacker = await generateP256KeyPair();

    const rootProof = await auth.signRootProof({
      request_id: "01J00000000000000000000501",
      iat: NOW - 30,
      exp: NOW + 3600,
      max_depth: 2,
      max_uses: 10,
      scopes: [
        "mandate:http:request?methods=DELETE,GET,POST&target=url:api.bank.example/v1",
        "mandate:browser:act?ops=write&origin=app.bank.example",
      ],
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
      cnf: { jwk: await exportPublicJwk(rootHolder.publicKey) },
    });

    const childRes = await attenuateOfflineProof(
      rootProof,
      await exportPrivateJwk(rootHolder.privateKey),
      {
        scopes: [
          "mandate:http:request?methods=GET,POST&target=url:api.bank.example/v1/accounts",
          "mandate:browser:act?ops=read&origin=app.bank.example",
        ],
        exp: NOW + 900,
        max_depth: 0,
        max_uses: 5,
        cnf: { jwk: await exportPublicJwk(leafHolder.publicKey) },
      },
      { now: NOW, expectedRpId: RP_ID, registry: CORE_MANDATE_REGISTRY },
    );
    expect(childRes.ok).toBe(true);
    if (!childRes.ok) return;

    const leafPrivJwk = await exportPrivateJwk(leafHolder.privateKey);
    const replayStore = createMemoryReplayStore();

    // 1. Authorized GET via Fetch Request with query string and trailing-slash root normalization check
    expect(
      defaultHttpScopeMapper({
        method: "GET",
        origin: "https://api.bank.example",
        host: "api.bank.example",
        path: "/",
        query: "",
      }),
    ).toBe("mandate:http:request?methods=GET&target=url:api.bank.example");

    const getUrl = "https://api.bank.example/v1/accounts/acct_1?limit=10&sort=asc";
    const signedGet = await signHttpRequest(
      { method: "GET", url: getUrl },
      childRes.proof,
      leafPrivJwk,
      { iat: NOW - 5, jti: "jti-get-01" },
    );
    expect(signedGet.headers[MANDATE_PROOF_HEADER]).toBe(signedGet.proofHeader);
    expect(signedGet.headers[MANDATE_POP_HEADER]).toBe(signedGet.pop);
    expect(signedGet.payload.query).toBe("limit=10&sort=asc");
    expect(signedGet.payload.body_sha256).toBeUndefined();

    const getReq = new Request(getUrl, { method: "GET", headers: signedGet.headers });
    const getVerified = await verifyHttpRequest(getReq, {
      now: NOW,
      expectedRpId: RP_ID, enrolledRootKeys,
      expectedWebAuthnOrigin: WEBAUTHN_ORIGIN,
      expectedRequestOrigin: "https://api.bank.example",
      registry: CORE_MANDATE_REGISTRY,
      replayStore,
    });
    expect(getVerified.ok).toBe(true);
    if (getVerified.ok) {
      expect(getVerified.depth).toBe(1);
      expect(getVerified.pop.jti).toBe("jti-get-01");
      expect(getVerified.requiredScope).toBe("mandate:http:request?methods=GET&target=url:api.bank.example/v1/accounts/acct_1");
      expect(getVerified.coveredBy).toBe("mandate:http:request?methods=GET,POST&target=url:api.bank.example/v1/accounts");
    }

    // 2. Replaying the exact same PoP hits ReplayStore -> pop_replayed
    const replayed = await verifyHttpRequest(getReq, {
      now: NOW,
      expectedRpId: RP_ID, enrolledRootKeys,
      registry: CORE_MANDATE_REGISTRY,
      replayStore,
    });
    expect(replayed.ok).toBe(false);
    if (!replayed.ok) expect(replayed.code).toBe("pop_replayed");

    // 3. Authorized POST with JSON body via real Fetch Request (verifies Request.clone() does not consume body)
    const postBody = JSON.stringify({ note: "reconcile", amount: 2500 });
    const postUrl = "https://api.bank.example/v1/accounts/acct_1/notes";
    const unsignedPost = new Request(postUrl, { method: "POST", body: postBody });
    const signedPost = await signHttpRequest(unsignedPost, childRes.proof, leafHolder.privateKey, {
      iat: NOW,
      jti: "jti-post-01",
    });
    expect(signedPost.payload.body_sha256?.length).toBe(43);

    const authedPost = new Request(postUrl, { method: "POST", headers: signedPost.headers, body: postBody });
    const postVerified = await verifyHttpRequest(authedPost, {
      now: NOW,
      expectedRpId: RP_ID, enrolledRootKeys,
      registry: CORE_MANDATE_REGISTRY,
      replayStore,
    });
    expect(postVerified.ok).toBe(true);
    expect(await authedPost.text()).toBe(postBody);

    // 4. Body mutation -> pop_body_mismatch (and does NOT pollute replay store before failing)
    const tamperedPost = new Request(postUrl, {
      method: "POST",
      headers: signedPost.headers,
      body: JSON.stringify({ note: "reconcile", amount: 99999 }),
    });
    const badBody = await verifyHttpRequest(tamperedPost, {
      now: NOW,
      expectedRpId: RP_ID, enrolledRootKeys,
      registry: CORE_MANDATE_REGISTRY,
    });
    expect(badBody.ok).toBe(false);
    if (!badBody.ok) expect(badBody.code).toBe("pop_body_mismatch");

    // 5. Stolen proof without PoP -> missing_pop
    const noPop = await verifyHttpRequest(
      { method: "GET", url: getUrl, headers: { [MANDATE_PROOF_HEADER]: signedGet.proofHeader } },
      { now: NOW, expectedRpId: RP_ID, enrolledRootKeys, registry: CORE_MANDATE_REGISTRY },
    );
    expect(noPop.ok).toBe(false);
    if (!noPop.ok) expect(noPop.code).toBe("missing_pop");

    // 6. Unsigned bot (no proof) -> missing_proof
    const noProof = await verifyHttpRequest(
      { method: "GET", url: getUrl },
      { now: NOW, expectedRpId: RP_ID, enrolledRootKeys, registry: CORE_MANDATE_REGISTRY },
    );
    expect(noProof.ok).toBe(false);
    if (!noProof.ok) expect(noProof.code).toBe("missing_proof");

    // 7. Wrong signing key / tampered PoP signature -> pop_invalid_signature
    const forgedPop = await signHttpRequest(
      { method: "GET", url: getUrl },
      childRes.proof,
      attacker.privateKey,
      { iat: NOW, jti: "jti-forged" },
    );
    const forgedRes = await verifyHttpRequest(
      { method: "GET", url: getUrl, headers: forgedPop.headers },
      { now: NOW, expectedRpId: RP_ID, enrolledRootKeys, registry: CORE_MANDATE_REGISTRY },
    );
    expect(forgedRes.ok).toBe(false);
    if (!forgedRes.ok) expect(forgedRes.code).toBe("pop_invalid_signature");

    const flippedRes = await verifyHttpRequest(
      {
        method: "GET",
        url: getUrl,
        headers: {
          [MANDATE_PROOF_HEADER]: signedGet.proofHeader,
          [MANDATE_POP_HEADER]: flipJwsSignatureByte(signedGet.pop),
        },
      },
      { now: NOW, expectedRpId: RP_ID, enrolledRootKeys, registry: CORE_MANDATE_REGISTRY },
    );
    expect(flippedRes.ok).toBe(false);
    if (!flippedRes.ok) expect(flippedRes.code).toBe("pop_invalid_signature");

    // 8. Replaying PoP on different path / query / method / origin -> pop_request_mismatch
    for (const badReq of [
      { method: "POST", url: getUrl },
      { method: "GET", url: "https://api.bank.example/v1/transfers" },
      { method: "GET", url: "https://api.bank.example/v1/accounts/acct_1?limit=999" },
      { method: "GET", url: "https://evil.bank.example/v1/accounts/acct_1?limit=10&sort=asc" },
    ]) {
      const mismatch = await verifyHttpRequest(
        { ...badReq, headers: signedGet.headers },
        { now: NOW, expectedRpId: RP_ID, enrolledRootKeys, registry: CORE_MANDATE_REGISTRY },
      );
      expect(mismatch.ok).toBe(false);
      if (!mismatch.ok) expect(mismatch.code).toBe("pop_request_mismatch");
    }

    // 9. Freshness boundaries (default 60s age, 30s skew) -> pop_expired
    const tooOld = await verifyHttpRequest(
      { method: "GET", url: getUrl, headers: signedGet.headers },
      { now: NOW + 56, expectedRpId: RP_ID, enrolledRootKeys, registry: CORE_MANDATE_REGISTRY }, // iat = NOW - 5 -> age = 61 > 60
    );
    expect(tooOld.ok).toBe(false);
    if (!tooOld.ok) expect(tooOld.code).toBe("pop_expired");

    const tooFuture = await verifyHttpRequest(
      { method: "GET", url: getUrl, headers: signedGet.headers },
      { now: NOW - 36, expectedRpId: RP_ID, enrolledRootKeys, registry: CORE_MANDATE_REGISTRY }, // iat = NOW - 5 -> future = 31 > 30
    );
    expect(tooFuture.ok).toBe(false);
    if (!tooFuture.ok) expect(tooFuture.code).toBe("pop_expired");

    // 10. Out-of-scope method (DELETE) & out-of-scope path (/v1/admin) -> not_covered
    const signedDelete = await signHttpRequest(
      { method: "DELETE", url: "https://api.bank.example/v1/accounts/acct_1" },
      childRes.proof,
      leafPrivJwk,
      { iat: NOW, jti: "jti-del" },
    );
    const delRes = await verifyHttpRequest(
      { method: "DELETE", url: "https://api.bank.example/v1/accounts/acct_1", headers: signedDelete.headers },
      { now: NOW, expectedRpId: RP_ID, enrolledRootKeys, registry: CORE_MANDATE_REGISTRY },
    );
    expect(delRes.ok).toBe(false);
    if (!delRes.ok) expect(delRes.code).toBe("not_covered");

    // 11. Custom scopeMapper: browser:act check succeeds; throwing mapper -> scope_mapping_failed
    const freshBrowser = await signHttpRequest(
      { method: "GET", url: getUrl },
      childRes.proof,
      leafPrivJwk,
      { iat: NOW, jti: "jti-browser-1" },
    );
    const browserOk = await verifyHttpRequest(
      { method: "GET", url: getUrl, headers: freshBrowser.headers },
      {
        now: NOW,
        expectedRpId: RP_ID, enrolledRootKeys,
        registry: CORE_MANDATE_REGISTRY,
        scopeMapper: () => "mandate:browser:act?ops=read&origin=app.bank.example",
      },
    );
    expect(browserOk.ok).toBe(true);

    const mapperErr = await verifyHttpRequest(
      { method: "GET", url: getUrl, headers: freshBrowser.headers },
      {
        now: NOW,
        expectedRpId: RP_ID, enrolledRootKeys,
        registry: CORE_MANDATE_REGISTRY,
        scopeMapper: () => {
          throw new Error("boom");
        },
      },
    );
    expect(mapperErr.ok).toBe(false);
    if (!mapperErr.ok) expect(mapperErr.code).toBe("scope_mapping_failed");

    // 12. Invalid URL with embedded creds -> invalid_http_request; unexpected PoP claim -> invalid_pop
    const badUrl = await verifyHttpRequest(
      { method: "GET", url: "https://user:pass@api.bank.example/v1/accounts", headers: signedGet.headers },
      { now: NOW, expectedRpId: RP_ID, enrolledRootKeys },
    );
    expect(badUrl.ok).toBe(false);
    if (!badUrl.ok) expect(badUrl.code).toBe("invalid_http_request");

    const extraClaimPop = await signCompactEs256Jws(
      { ...signedGet.payload, extra: true },
      leafHolder.privateKey,
      { typ: MANDATE_POP_JWS_TYP },
    );
    const extraRes = await verifyHttpRequest(
      {
        method: "GET",
        url: getUrl,
        headers: { [MANDATE_PROOF_HEADER]: signedGet.proofHeader, [MANDATE_POP_HEADER]: extraClaimPop },
      },
      { now: NOW, expectedRpId: RP_ID, enrolledRootKeys, registry: CORE_MANDATE_REGISTRY },
    );
    expect(extraRes.ok).toBe(false);
    if (!extraRes.ok) expect(extraRes.code).toBe("invalid_pop");

    // 13. Non-canonical raw JSON header still accepted cleanly alongside base64url
    const rawJsonProofRes = await verifyHttpRequest(
      {
        method: "GET",
        url: getUrl,
        headers: {
          [MANDATE_PROOF_HEADER]: canonicalJson(childRes.proof),
          [MANDATE_POP_HEADER]: freshBrowser.pop,
        },
      },
      { now: NOW, expectedRpId: RP_ID, enrolledRootKeys, registry: CORE_MANDATE_REGISTRY },
    );
    expect(rawJsonProofRes.ok).toBe(true);

    // 14. alg:none PoP rejected as invalid_pop
    const parts = signedGet.pop.split(".");
    const algNonePop = `${base64UrlEncode(utf8Encode(canonicalJson({ alg: "none", typ: MANDATE_POP_JWS_TYP })))}.${parts[1]}.${parts[2]}`;
    const algNoneRes = await verifyHttpRequest(
      {
        method: "GET",
        url: getUrl,
        headers: { [MANDATE_PROOF_HEADER]: signedGet.proofHeader, [MANDATE_POP_HEADER]: algNonePop },
      },
      { now: NOW, expectedRpId: RP_ID, enrolledRootKeys, registry: CORE_MANDATE_REGISTRY },
    );
    expect(algNoneRes.ok).toBe(false);
    if (!algNoneRes.ok) expect(algNoneRes.code).toBe("invalid_pop");
  });

  // admits: algorithmic: evicting an unexpired nonce at capacity would let it replay; depends on clock and capacity, which no type sees.
  test("createMemoryReplayStore refuses new nonces at capacity and frees them on expiry", () => {
    let clock = 1000;
    const store = createMemoryReplayStore({ maxEntries: 2, now: () => clock });
    expect(store.size).toBe(0);
    expect(store.consume("a", 1060)).toBe(true);
    expect(store.consume("a", 1060)).toBe(false);
    expect(store.consume("b", 1060)).toBe(true);
    expect(store.size).toBe(2);

    // Full of unexpired nonces: "c" is refused and neither "a" nor "b" becomes replayable.
    expect(store.consume("c", 1060)).toBe(false);
    expect(store.size).toBe(2);
    expect(store.consume("a", 1060)).toBe(false);
    expect(store.consume("b", 1060)).toBe(false);

    // Expiry frees capacity for new and repeated nonces
    clock = 1061;
    expect(store.consume("c", 1120)).toBe(true);
    expect(store.consume("b", 1120)).toBe(true);
    expect(store.consume("d", 1120)).toBe(false);
    store.clear();
    expect(store.size).toBe(0);
  });

  // admits: integration: the verifier's nonce expiry and the store's pruning must agree on the last second a PoP is fresh.
  test("a PoP cannot be replayed at the last second of its freshness window with zero clock skew", async () => {
    const auth = await createSoftAuthenticator({ rpId: RP_ID, origin: WEBAUTHN_ORIGIN });
    const kp = await generateP256KeyPair();
    const proof = await auth.signRootProof({
      request_id: "01J00000000000000000000009",
      iat: NOW - 10,
      exp: NOW + 3600,
      max_depth: 0,
      max_uses: 1,
      scopes: ["mandate:http:request?methods=GET&target=url:api.example.com/v1"],
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000000" },
      cnf: { jwk: await exportPublicJwk(kp.publicKey) },
    });
    const url = "https://api.example.com/v1";
    const signed = await signHttpRequest({ method: "GET", url }, proof, kp.privateKey, { iat: NOW });
    const replayStore = createMemoryReplayStore({ maxEntries: 1 });
    const verifyAt = (now: number) =>
      verifyHttpRequest(
        { method: "GET", url, headers: signed.headers },
        { now, enrolledRootKeys: [auth.publicKeyJwk], maxPopAgeSeconds: 60, maxClockSkewSeconds: 0, replayStore, registry: CORE_MANDATE_REGISTRY },
      );
    expect((await verifyAt(NOW)).ok).toBe(true);
    const replay = await verifyAt(NOW + 60);
    expect(replay.ok).toBe(false);
    if (!replay.ok) expect(replay.code).toBe("pop_replayed");
  });
});
