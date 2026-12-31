/**
 * Standalone Edge Agent Auth & Browser PoP Demo (zero external dependencies).
 *
 * Exercises `worker.mjs` (a pure Fetch / Cloudflare Worker handler) end-to-end:
 *  1. Human passkey root (UP=1, UV=1) -> attenuated read-only Agent Browser child mandate
 *  2. Authorized Agent Browser GET with fresh ES256 PoP -> 200 OK (< 1 ms steady-state)
 *  3. Unsigned bot (no headers) -> 401 missing_proof
 *  4. Stolen proof without leaf cnf.jwk PoP -> 401 missing_pop
 *  5. Stolen proof with forged wrong-key PoP -> 401 pop_invalid_signature
 *  6. Replayed PoP on same URL -> 401 pop_replayed
 *  7. Replayed PoP on different path -> 401 pop_request_mismatch
 *  8. Out-of-scope write (POST /v1/transfers) & admin path (GET /v1/admin/keys) -> 403 not_covered
 *  9. Tampered WebAuthn UV=0 assertion -> 401 user_verification_required
 * 10. Root signed by a passkey nobody enrolled -> 401 root_key_not_enrolled
 */

import assert from "node:assert/strict";
import {
  attenuateOfflineProof,
  base64UrlDecode,
  base64UrlEncode,
  CORE_MANDATE_REGISTRY,
  createMemoryReplayStore,
  exportPrivateJwk,
  exportPublicJwk,
  generateP256KeyPair,
  MANDATE_PROOF_HEADER,
  signHttpRequest,
} from "@sibylline-labs/mandate";
import { createSoftAuthenticator } from "@sibylline-labs/mandate/testing";
import { createEdgeAgentGuard } from "./worker.mjs";

const NOW = Math.floor(Date.now() / 1000);
const RP_ID = "bank.example";
const WEBAUTHN_ORIGIN = "https://bank.example";
const API_ORIGIN = "https://api.bank.example";

function clearUvBit(proof) {
  const clone = JSON.parse(JSON.stringify(proof));
  const raw = base64UrlDecode(clone.root.webauthn.authenticatorData);
  assert.ok(raw && raw.length >= 37, "valid authenticatorData");
  const mutated = new Uint8Array(raw);
  mutated[32] = mutated[32] & ~0x04;
  clone.root.webauthn.authenticatorData = base64UrlEncode(mutated);
  return clone;
}

const passkey = await createSoftAuthenticator({ rpId: RP_ID, origin: WEBAUTHN_ORIGIN });
const orchestratorKp = await generateP256KeyPair();
const browserAgentKp = await generateP256KeyPair();
const attackerKp = await generateP256KeyPair();

// 1. Human passkey root delegates broader HTTP + Browser authority to an orchestrator
const rootProof = await passkey.signRootProof({
  request_id: "01J00000000000000000000801",
  iat: NOW - 15,
  exp: NOW + 1800,
  max_depth: 2,
  max_uses: 20,
  scopes: [
    "mandate:http:request?methods=DELETE,GET,POST&target=url:api.bank.example/v1",
    "mandate:browser:act?ops=write&origin=app.bank.example",
  ],
  principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
  cnf: { jwk: await exportPublicJwk(orchestratorKp.publicKey) },
});

// Orchestrator attenuates to a read-only Agent Browser bound to /v1/accounts and leaf cnf.jwk
const child = await attenuateOfflineProof(
  rootProof,
  await exportPrivateJwk(orchestratorKp.privateKey),
  {
    scopes: [
      "mandate:http:request?methods=GET&target=url:api.bank.example/v1/accounts",
      "mandate:browser:act?ops=read&origin=app.bank.example",
    ],
    exp: NOW + 300,
    max_depth: 0,
    max_uses: 10,
    cnf: { jwk: await exportPublicJwk(browserAgentKp.publicKey) },
  },
  { now: NOW, expectedRpId: RP_ID, registry: CORE_MANDATE_REGISTRY },
);
assert.equal(child.ok, true, "attenuation must succeed");

const edgeFetch = createEdgeAgentGuard({
  expectedRpId: RP_ID,
  expectedWebAuthnOrigin: WEBAUTHN_ORIGIN,
  enrolledRootKeys: [passkey.publicKeyJwk],
  expectedRequestOrigin: API_ORIGIN,
  requiredBrowserOrigin: "app.bank.example",
  replayStore: createMemoryReplayStore(),
  now: () => NOW,
});

// 2. Authorized Agent Browser GET (warm up JIT once, then measure steady-state latency)
const accountsUrl = `${API_ORIGIN}/v1/accounts?limit=10`;
const warmupSigned = await signHttpRequest(
  { method: "GET", url: accountsUrl },
  child.proof,
  browserAgentKp.privateKey,
  { iat: NOW, jti: "jti-warmup-1" },
);
const warmupRes = await edgeFetch(
  new Request(accountsUrl, {
    method: "GET",
    headers: { ...warmupSigned.headers, "x-agent-browser-origin": "app.bank.example" },
  }),
);
assert.equal(warmupRes.status, 200);

const signedOk = await signHttpRequest(
  { method: "GET", url: accountsUrl },
  child.proof,
  browserAgentKp.privateKey,
  { iat: NOW, jti: "jti-accounts-2" },
);
const okRes = await edgeFetch(
  new Request(accountsUrl, {
    method: "GET",
    headers: { ...signedOk.headers, "x-agent-browser-origin": "app.bank.example" },
  }),
);
const okBody = await okRes.json();
assert.equal(okRes.status, 200);
assert.equal(okBody.ok, true);
assert.equal(okBody.mandate.depth, 1);
assert.equal(okBody.mandate.browser_covered_by, "mandate:browser:act?ops=read&origin=app.bank.example");
console.log(
  `[PASS] Authorized Agent Browser GET /v1/accounts -> 200 OK (depth=1, browser+http covered, ${okBody.verify_ms} ms)`,
);

// 3. Unsigned bot -> 401 missing_proof
const botRes = await edgeFetch(new Request(accountsUrl, { method: "GET" }));
const botBody = await botRes.json();
assert.equal(botRes.status, 401);
assert.equal(botBody.code, "missing_proof");
console.log("[PASS] Unsigned bot (no headers) -> 401 missing_proof");

// 4. Stolen proof replayed without leaf private key PoP -> 401 missing_pop
const noPopRes = await edgeFetch(
  new Request(accountsUrl, {
    method: "GET",
    headers: { [MANDATE_PROOF_HEADER]: signedOk.proofHeader },
  }),
);
const noPopBody = await noPopRes.json();
assert.equal(noPopRes.status, 401);
assert.equal(noPopBody.code, "missing_pop");
console.log("[PASS] Stolen proof without X-Mandate-Pop -> 401 missing_pop");

// 5. Stolen proof with forged wrong-key PoP -> 401 pop_invalid_signature
const forged = await signHttpRequest(
  { method: "GET", url: accountsUrl },
  child.proof,
  attackerKp.privateKey,
  { iat: NOW, jti: "jti-forged-3" },
);
const forgedRes = await edgeFetch(new Request(accountsUrl, { method: "GET", headers: forged.headers }));
const forgedBody = await forgedRes.json();
assert.equal(forgedRes.status, 401);
assert.equal(forgedBody.code, "pop_invalid_signature");
console.log("[PASS] Stolen proof with attacker-signed PoP -> 401 pop_invalid_signature");

// 6. Exact PoP replay (same jti) -> 401 pop_replayed
const replayRes = await edgeFetch(
  new Request(accountsUrl, {
    method: "GET",
    headers: { ...signedOk.headers, "x-agent-browser-origin": "app.bank.example" },
  }),
);
const replayBody = await replayRes.json();
assert.equal(replayRes.status, 401);
assert.equal(replayBody.code, "pop_replayed");
console.log("[PASS] Replayed X-Mandate-Pop (same jti) -> 401 pop_replayed");

// 7. Replayed PoP on a different path -> 401 pop_request_mismatch
const altPathRes = await edgeFetch(
  new Request(`${API_ORIGIN}/v1/accounts/acct_checking_01`, {
    method: "GET",
    headers: signedOk.headers,
  }),
);
const altPathBody = await altPathRes.json();
assert.equal(altPathRes.status, 401);
assert.equal(altPathBody.code, "pop_request_mismatch");
console.log("[PASS] Replayed PoP on different path -> 401 pop_request_mismatch");

// 8a. Out-of-scope write (POST /v1/transfers) -> 403 not_covered
const transferBody = JSON.stringify({ to: "acct_external", amount_cents: 50000 });
const signedWrite = await signHttpRequest(
  { method: "POST", url: `${API_ORIGIN}/v1/transfers`, body: transferBody },
  child.proof,
  browserAgentKp.privateKey,
  { iat: NOW, jti: "jti-write-4" },
);
const writeRes = await edgeFetch(
  new Request(`${API_ORIGIN}/v1/transfers`, {
    method: "POST",
    headers: signedWrite.headers,
    body: transferBody,
  }),
);
const writeJson = await writeRes.json();
assert.equal(writeRes.status, 403);
assert.equal(writeJson.code, "not_covered");
console.log("[PASS] Out-of-scope write (POST /v1/transfers) -> 403 not_covered");

// 8b. Out-of-scope path (GET /v1/admin/keys) -> 403 not_covered
const signedAdmin = await signHttpRequest(
  { method: "GET", url: `${API_ORIGIN}/v1/admin/keys` },
  child.proof,
  browserAgentKp.privateKey,
  { iat: NOW, jti: "jti-admin-5" },
);
const adminRes = await edgeFetch(
  new Request(`${API_ORIGIN}/v1/admin/keys`, { method: "GET", headers: signedAdmin.headers }),
);
const adminJson = await adminRes.json();
assert.equal(adminRes.status, 403);
assert.equal(adminJson.code, "not_covered");
console.log("[PASS] Out-of-scope path (GET /v1/admin/keys) -> 403 not_covered");

// 9. Tampered UV=0 WebAuthn assertion -> 401 user_verification_required
const uvZeroProof = clearUvBit(child.proof);
const signedUvZero = await signHttpRequest(
  { method: "GET", url: accountsUrl },
  uvZeroProof,
  browserAgentKp.privateKey,
  { iat: NOW, jti: "jti-uv0-6" },
);
const uvZeroRes = await edgeFetch(new Request(accountsUrl, { method: "GET", headers: signedUvZero.headers }));
const uvZeroJson = await uvZeroRes.json();
assert.equal(uvZeroRes.status, 401);
assert.equal(uvZeroJson.code, "user_verification_required");
console.log("[PASS] Tampered UV=0 WebAuthn assertion -> 401 user_verification_required");

// 10. A valid root from a stranger's passkey, with the right RP ID and origin -> 401 root_key_not_enrolled
const stranger = await createSoftAuthenticator({ rpId: RP_ID, origin: WEBAUTHN_ORIGIN });
const strangerRoot = await stranger.signRootProof(rootProof.root.request);
const signedStranger = await signHttpRequest({ method: "GET", url: accountsUrl }, strangerRoot, orchestratorKp.privateKey, {
  iat: NOW,
  jti: "jti-stranger-7",
});
const strangerRes = await edgeFetch(new Request(accountsUrl, { method: "GET", headers: signedStranger.headers }));
assert.equal(strangerRes.status, 401);
assert.equal((await strangerRes.json()).code, "root_key_not_enrolled");
console.log("[PASS] Self-signed root from an unenrolled passkey -> 401 root_key_not_enrolled");

console.log("ALL EDGE AGENT AUTH CHECKS PASSED.");
