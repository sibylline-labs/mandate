/**
 * Writes `vectors/strict-wire-v1.json`: DER-first signatures, closed wire keys and replay capacity.
 * Run with `bun tests/support/generate-strict-wire-vectors.ts` after changing a wire shape.
 */
import { readFileSync, writeFileSync } from "node:fs";
import {
  base64UrlDecode,
  base64UrlEncode,
  canonicalJson,
  exportPublicJwk,
  generateP256KeyPair,
  MANDATE_POP_HEADER,
  rootRequestDigest,
  sha256,
  signHttpRequest,
  utf8Encode,
  type MandateOfflineProof,
  type MandateRootRequest,
} from "../../packages/core/src/index.js";
import { createSoftAuthenticator } from "../../packages/core/src/testing/index.js";
import { shortDerSignature } from "./short-der-signature.js";

const NOW = 1_760_000_000;
const RP_ID = "mandate.example";
const options = { now: NOW, expectedRpId: RP_ID, expectedOrigin: `https://${RP_ID}` };
const auth = await createSoftAuthenticator({ rpId: RP_ID, credentialId: "cred-vector-strict-1" });
const agent = await generateP256KeyPair();
const agentJwk = await exportPublicJwk(agent.publicKey);

const request: MandateRootRequest = {
  request_id: "01J00000000000000000000901",
  iat: NOW - 60,
  exp: NOW + 3600,
  max_depth: 1,
  max_uses: 5,
  scopes: ["mandate:http:request?methods=GET&target=url:api.example.com/v1"],
  principal: { _tag: "member", member_id: "mem_01J00000000000000000000901" },
  cnf: { jwk: agentJwk },
};
const proof = await auth.signRootProof(request);

type Json = Record<string, unknown>;
const refused = (code: string) => ({ ok: false, code });
const accepted = { ok: true };
const cases: Array<Json & { readonly id: string }> = [];

/** Sign a compact JWS with an arbitrary header, which `signCompactEs256Jws` does not allow. */
async function signJws(header: Json, payload: Json): Promise<string> {
  const input = `${base64UrlEncode(utf8Encode(canonicalJson(header)))}.${base64UrlEncode(utf8Encode(canonicalJson(payload)))}`;
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, agent.privateKey, utf8Encode(input));
  return `${input}.${base64UrlEncode(new Uint8Array(sig))}`;
}

function offline(id: string, bundle: unknown, expect: Json, extra: Json = {}): void {
  const { kty, crv, x, y } = (bundle as MandateOfflineProof).root.public_key_jwk;
  cases.push({ id, kind: "offline", proof: bundle, options: { ...options, ...extra, enrolledRootKeys: [{ kty, crv, x, y }] }, expect });
}

// 1. Signature encodings
const wa = proof.root.webauthn;
const clientDataHash = await sha256(base64UrlDecode(wa.clientDataJSON)!);
const signedData = new Uint8Array([...base64UrlDecode(wa.authenticatorData)!, ...clientDataHash]);
const short = await shortDerSignature(signedData);
const withSignature = (signature: Uint8Array): MandateOfflineProof => ({
  ...proof,
  root: { ...proof.root, public_key_jwk: short.publicKeyJwk, webauthn: { ...wa, signature: base64UrlEncode(signature) } },
});
const brokenDer = Uint8Array.from(short.der);
brokenDer[3] = brokenDer[3]! + 1;

offline("der_64_bytes", withSignature(short.der), accepted);
offline("der_64_bytes_raw_allowed", withSignature(short.der), accepted, { allowRawP1363: true });
offline("der_64_bytes_malformed", withSignature(brokenDer), refused("invalid_signature"));
offline("der_64_bytes_malformed_raw_allowed", withSignature(brokenDer), refused("invalid_signature"), { allowRawP1363: true });
offline("raw_p1363_default_refused", withSignature(short.raw), refused("invalid_signature"));
offline("raw_p1363_opt_in", withSignature(short.raw), accepted, { allowRawP1363: true });

// 2. Undeclared keys on the proof. Root request changes are re-signed, so only the key check can refuse them.
const structure = refused("invalid_structure");
offline("unknown_proof_key", { ...proof, nbf: NOW }, structure);
offline("unknown_root_key", { ...proof, root: { ...proof.root, aud: "api.example.com" } }, structure);
offline("unknown_webauthn_key", { ...proof, root: { ...proof.root, webauthn: { ...wa, userHandle: "AA" } } }, structure);
offline(
  "unknown_public_key_jwk_member",
  { ...proof, root: { ...proof.root, public_key_jwk: { ...proof.root.public_key_jwk, x5c: [] } } },
  structure,
);
const rootMutations: ReadonlyArray<readonly [string, Json]> = [
  ["unknown_request_key", { constraints: { geo_fence: "GB" } }],
  ["unknown_principal_key", { principal: { ...request.principal, role: "admin" } }],
  ["unknown_cnf_key", { cnf: { jwk: agentJwk, exp: NOW } }],
  ["unknown_cnf_jwk_member", { cnf: { jwk: { ...agentJwk, geo_fence: "GB" } } }],
];
for (const [id, change] of rootMutations) {
  offline(id, await auth.signRootProof({ ...request, ...change } as MandateRootRequest), structure);
}

// 3. Undeclared keys on a validly signed delegation link
const linkHeader = { alg: "ES256", typ: "mandate-link+jws" };
const link = {
  parent_digest: await rootRequestDigest(request),
  iat: NOW,
  exp: NOW + 600,
  max_depth: 0,
  max_uses: 1,
  scopes: request.scopes,
};
const linkCases: ReadonlyArray<readonly [string, Json, Json, Json]> = [
  ["declared_link_keys", linkHeader, link, accepted],
  ["unknown_link_key", linkHeader, { ...link, nbf: NOW + 300 }, structure],
  ["unknown_link_principal_key", linkHeader, { ...link, principal: { _tag: "session", session_id: "s1", role: "x" } }, structure],
  ["unknown_link_cnf_key", linkHeader, { ...link, cnf: { jwk: agentJwk, aud: "x" } }, structure],
  ["unknown_link_header_member", { ...linkHeader, geo_fence: "GB" }, link, structure],
  ["critical_link_header", { ...linkHeader, crit: ["geo_fence"], geo_fence: "GB" }, link, refused("bad_jws")],
];
for (const [id, header, payload, expect] of linkCases) {
  offline(id, { ...proof, links: [await signJws(header, payload)] }, expect);
}

// 4. Undeclared keys on the per-request proof of possession
const url = "https://api.example.com/v1/orders";
const signed = await signHttpRequest({ method: "GET", url }, proof, agent.privateKey, { iat: NOW, jti: "strict-wire-1" });
const popHeader = { alg: "ES256", typ: "mandate-pop+jws" };
const popCases: ReadonlyArray<readonly [string, Json, Json, Json]> = [
  ["declared_pop_keys", popHeader, { ...signed.payload }, accepted],
  ["unknown_pop_key", popHeader, { ...signed.payload, aud: "x" }, refused("invalid_pop")],
  ["unknown_pop_header_member", { ...popHeader, geo_fence: "GB" }, { ...signed.payload }, refused("invalid_pop")],
];
for (const [id, header, payload, expect] of popCases) {
  const headers = { ...signed.headers, [MANDATE_POP_HEADER]: await signJws(header, payload) };
  cases.push({ id, kind: "http", request: { method: "GET", url, headers }, options: { now: NOW, expectedRpId: RP_ID, enrolledRootKeys: [auth.publicKeyJwk] }, expect });
}

// 5. Undeclared keys on the compatibility bundle and the online stamp, from their valid golden cases
const golden = (file: string) => (JSON.parse(readFileSync(`vectors/${file}`, "utf8")) as { cases: Array<Json> }).cases[0]!;
const bundle = golden("legacy-attestation-v1.json").bundle as { root: Json & { webauthn: Json }; child_attestation: Json };
const legacyCases: ReadonlyArray<readonly [string, Json, Json]> = [
  ["legacy_declared_keys", bundle, accepted],
  ["legacy_unknown_bundle_key", { ...bundle, nbf: NOW }, structure],
  ["legacy_unknown_root_key", { ...bundle, root: { ...bundle.root, aud: "x" } }, structure],
  ["legacy_unknown_webauthn_key", { ...bundle, root: { ...bundle.root, webauthn: { ...bundle.root.webauthn, x: 1 } } }, structure],
  [
    "legacy_unknown_public_key_jwk_member",
    { ...bundle, root: { ...bundle.root, public_key_jwk: { ...(bundle.root.public_key_jwk as Json), x5c: [] } } },
    structure,
  ],
  [
    "legacy_unknown_child_jwk_member",
    { ...bundle, child_attestation: { ...bundle.child_attestation, public_key_jwk: { ...(bundle.child_attestation.public_key_jwk as Json), x5c: [] } } },
    structure,
  ],
  ["legacy_unknown_child_key", { ...bundle, child_attestation: { ...bundle.child_attestation, exp: NOW } }, structure],
];
for (const [id, value, expect] of legacyCases) cases.push({ id, kind: "legacy", bundle: value, expect });

const { stamp, jwks } = golden("stamp-v1.json") as { stamp: Json; jwks: Json };
cases.push({ id: "stamp_granted_use_keys", kind: "stamp", stamp: { ...stamp, _tag: "granted", used_at: NOW }, jwks, expect: accepted });
cases.push({ id: "stamp_unknown_key", kind: "stamp", stamp: { ...stamp, nbf: NOW }, jwks, expect: refused("malformed") });

// 6. The signed use attestation: its token type, and claims it does not declare. Every token is validly signed.
const { attestation: _signed, id: mandate_id, ...bound } = stamp;
const issuerJwks = { keys: [{ ...agentJwk, kid: "strict-wire-issuer" }] };
const useHeader = { alg: "ES256", kid: "strict-wire-issuer", typ: "mandate-use+jws" };
const { typ: _typ, ...untyped } = useHeader;
const required = { ...bound, mandate_id, iat: NOW };
const use = { ...required, iss: `https://${RP_ID}`, org_id: "org_01J00000000000000000000901" };
const useCases: ReadonlyArray<readonly [string, Json, Json, Json]> = [
  ["attestation_declared_claims", useHeader, use, accepted],
  ["attestation_optional_claims_absent", useHeader, required, accepted],
  ["attestation_unknown_nbf", useHeader, { ...use, nbf: NOW + 300 }, refused("malformed")],
  ["attestation_unknown_aud", useHeader, { ...use, aud: "api.example.com" }, refused("malformed")],
  ["attestation_typ_of_another_class", { ...useHeader, typ: "mandate-card-receipt+jws" }, use, refused("malformed")],
  ["attestation_typ_missing", untyped, use, refused("malformed")],
];
for (const [id, header, payload, expect] of useCases) {
  cases.push({ id, kind: "stamp", stamp: { ...stamp, attestation: await signJws(header, payload) }, jwks: issuerJwks, expect });
}

// 7. A bounded replay store never forgets an unexpired nonce
cases.push({
  id: "replay_store_full_refuses",
  kind: "replay",
  maxEntries: 2,
  steps: [
    { jti: "a", expiresAt: 1060, now: 1000, expect: true },
    { jti: "b", expiresAt: 1090, now: 1000, expect: true },
    { jti: "c", expiresAt: 1090, now: 1000, expect: false },
    { jti: "a", expiresAt: 1060, now: 1000, expect: false },
    { jti: "c", expiresAt: 1120, now: 1060, expect: true },
    { jti: "b", expiresAt: 1090, now: 1060, expect: false },
  ],
});

writeFileSync("vectors/strict-wire-v1.json", `${JSON.stringify({ version: "mandate-vectors/strict-wire-v1", cases }, null, 2)}\n`);
console.log(`vectors/strict-wire-v1.json: ${cases.length} cases`);
