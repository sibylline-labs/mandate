/** Seeded signature, key, and WebAuthn cases for `fuzz:crypto`. */

import { base64UrlDecode, base64UrlEncode, derToP1363, hexEncode, p1363ToDer, utf8Encode } from "../../../packages/core/dist/index.js";
import type { VerdictCase } from "../runtime/verdicts.mjs";
import { authDataFor, clientDataFor, forgeAssertion, forgeJws, forgeLegacyRoot, nested, ORIGIN, RP_ID, signRaw, type Key } from "./forge.js";
import { createRng, type Rng } from "./prng.js";

export type SeededCase = VerdictCase & { readonly seed?: number };

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const MAX = (1n << 256n) - 1n;

const limb = (n: bigint): Uint8Array => Uint8Array.from(n.toString(16).padStart(64, "0").match(/../g)!, (h) => Number.parseInt(h, 16));
const toBig = (bytes: Uint8Array): bigint => BigInt(`0x${hexEncode(bytes)}`);
const concat = (...parts: ReadonlyArray<Uint8Array | ReadonlyArray<number>>): Uint8Array => Uint8Array.from(parts.flatMap((p) => [...p]));
const mod = (n: bigint): bigint => ((n % P) + P) % P;
const onCurve = (x: bigint, y: bigint): boolean => x < P && y < P && mod(y * y) === mod(x * x * x - 3n * x + B);
const b64 = (n: bigint): string => base64UrlEncode(limb(n));

/** Every pair of boundary scalars, in both encodings. None can be a valid signature. */
export async function scalarCases(key: Key): Promise<Array<SeededCase>> {
  const good = await signRaw(key, utf8Encode("m"));
  const [r, s] = [toBig(good.subarray(0, 32)), toBig(good.subarray(32))];
  const edges: ReadonlyArray<readonly [string, bigint]> = [["0", 0n], ["1", 1n], ["n-1", N - 1n], ["n", N], ["n+1", N + 1n], ["p", P], ["max", MAX]];
  const pairs: Array<readonly [string, bigint, bigint, string]> = [
    ["valid", r, s, "ok"],
    // ECDSA accepts (r, n - s) wherever it accepts (r, s). No Mandate digest covers signature bytes.
    ["mirrored s", r, N - s, "ok"],
    ...edges.flatMap(([a, x]) => [[`r=${a}`, x, s, "refused"], [`s=${a}`, r, x, "refused"], ...edges.map(([b, y]) => [`r=${a} s=${b}`, x, y, "refused"] as const)] as const),
  ];
  return pairs.map(([id, x, y, want]) => ({
    id: `scalar/${id}`,
    kind: "ecdsa",
    input: { jwk: key.jwk, msg: hexEncode(utf8Encode("m")), sig: hexEncode(concat(limb(x), limb(y))), raw: true },
    want,
  }));
}

/** Malformed and hostile JWKs. The two on-curve controls must import. */
export function jwkCases(key: Key): Array<SeededCase> {
  const [x, y] = [toBig(base64UrlDecode(key.jwk.x)!), toBig(base64UrlDecode(key.jwk.y)!)];
  const base = { kty: "EC", crv: "P-256", x: key.jwk.x, y: key.jwk.y };
  // The curve has a point at x = 5, whose unreduced form 5 + p still fits in 32 bytes.
  const small = { x: 5n, y: 0x459243b9aa581806fe913bce99817ade11ca503c64d9a3c533415c083248fbccn };
  if (!onCurve(small.x, small.y)) throw new Error("the x = 5 test point is not on the curve");
  const last = "AEIMQUYcgkosw048".includes(key.jwk.x.at(-1)!) ? "B" : "A";
  const bad: ReadonlyArray<readonly [string, unknown]> = [
    ["off curve", { ...base, y: b64(y ^ 1n) }],
    ["swapped coordinates", { ...base, x: key.jwk.y, y: key.jwk.x }],
    ["infinity as zeros", { ...base, x: b64(0n), y: b64(0n) }],
    ["x unreduced", { ...base, x: b64(small.x + P), y: b64(small.y) }],
    ["x = p", { ...base, x: b64(P) }],
    ["y = p", { ...base, y: b64(P) }],
    ["coordinates = 2^256-1", { ...base, x: b64(MAX), y: b64(MAX) }],
    ["crv P-384", { ...base, crv: "P-384" }],
    ["crv secp256k1", { ...base, crv: "secp256k1" }],
    ["crv lower case", { ...base, crv: "p-256" }],
    ["kty RSA", { ...base, kty: "RSA" }],
    ["kty oct with k", { kty: "oct", k: key.jwk.x, alg: "HS256" }],
    ["alg HS256", { ...base, alg: "HS256" }],
    ["alg none", { ...base, alg: "none" }],
    ["use enc", { ...base, use: "enc" }],
    ["private d", { ...base, d: key.jwk.x }],
    ["private d empty", { ...base, d: "" }],
    ["private d null", { ...base, d: null }],
    ["42 characters", { ...base, x: key.jwk.x.slice(1) }],
    ["44 characters", { ...base, x: `${key.jwk.x}A` }],
    ["padded", { ...base, x: `${key.jwk.x}=` }],
    ["trailing bits", { ...base, x: key.jwk.x.slice(0, -1) + last }],
    ["standard base64 alphabet", { ...base, x: `+${key.jwk.x.slice(1)}` }],
    ["whitespace", { ...base, x: ` ${key.jwk.x.slice(1)}` }],
    ["x as number", { ...base, x: 5 }],
    ["x as array", { ...base, x: [key.jwk.x] }],
    ["missing y", { kty: "EC", crv: "P-256", x: key.jwk.x }],
    ["empty kid", { ...base, kid: "" }],
    ["long kid", { ...base, kid: "k".repeat(129) }],
    ["array", [base]],
    ["string", JSON.stringify(base)],
    ["null", null],
  ];
  return [
    { id: "jwk/valid", kind: "jwk", input: { jwk: base }, want: "ok" },
    { id: "jwk/negated point", kind: "jwk", input: { jwk: { ...base, y: b64(P - y) } }, want: onCurve(x, P - y) ? "ok" : "refused" },
    ...bad.map(([id, jwk]): SeededCase => ({ id: `jwk/${id}`, kind: "jwk", input: { jwk }, want: "refused" })),
  ];
}

const der = (r: ReadonlyArray<number> | Uint8Array, s: ReadonlyArray<number> | Uint8Array): Uint8Array =>
  concat([0x30, r.length + s.length + 4, 0x02, r.length], r, [0x02, s.length], s);

/** Break one structural rule of a valid DER signature. */
function mutateDer(rng: Rng, sig: Uint8Array): readonly [string, Uint8Array] {
  const rLen = sig[3]!;
  const r = sig.subarray(4, 4 + rLen);
  const s = sig.subarray(6 + rLen);
  const body = sig.subarray(2);
  const options: ReadonlyArray<() => readonly [string, Uint8Array]> = [
    () => ["indefinite length", concat([0x30, 0x80], body, [0, 0])],
    () => ["long-form length", concat([0x30, 0x81, body.length], body)],
    () => ["two-byte length", concat([0x30, 0x82, 0, body.length], body)],
    () => ["long-form integer length", concat([0x30, body.length + 1, 0x02, 0x81, rLen], r, sig.subarray(4 + rLen))],
    () => ["negative r", der(concat([0x80 | rng.int(0, 127)], rng.bytes(31)), s)],
    () => ["over-padded r", der(concat([0, 0], r), s)],
    () => ["zero-padded r", der(concat([0], (r[0]! & 0x80) === 0 && r[0] !== 0 ? r : [0x11]), s)],
    () => ["33-byte limb", der(concat([1 + rng.int(0, 126)], rng.bytes(32)), s)],
    () => ["empty r", der([], s)],
    () => ["zero s", der(r, [0])],
    () => ["trailing byte", concat(sig, [rng.int(0, 255)])],
    () => ["trailing byte inside", concat([0x30, body.length + 1], body, [rng.int(0, 255)])],
    () => ["truncated", sig.subarray(0, rng.int(0, sig.length - 1))],
    () => ["wrong outer tag", concat([rng.pick([0x31, 0x02, 0x10, 0x00])], sig.subarray(1))],
    () => ["wrong inner tag", concat(sig.subarray(0, 2), [rng.pick([0x03, 0x22, 0x82])], sig.subarray(3))],
    () => ["third integer", concat([0x30, body.length + 3], body, [0x02, 0x01, 0x01])],
    () => ["one integer", concat([0x30, rLen + 2, 0x02, rLen], r)],
    () => ["length overrun", concat(sig.subarray(0, 3), [0x7f], sig.subarray(4))],
  ];
  return rng.pick(options)();
}

function derCase(rng: Rng, seed: number): SeededCase {
  // Limbs of every width, not only the 32-byte ones real signatures nearly always have.
  const narrow = (): Uint8Array => {
    const bytes = rng.bytes(32);
    bytes.fill(0, 0, rng.chance(0.5) ? 0 : rng.int(0, 31));
    if (bytes.every((b) => b === 0)) bytes[31] = 1;
    return bytes;
  };
  const raw = concat(narrow(), narrow());
  const sig = p1363ToDer(raw)!;
  if (rng.chance(0.25)) return { id: "der/round trip", seed, kind: "der", input: { sig: hexEncode(sig), allowRaw: false }, want: `ok:${hexEncode(raw)}` };
  if (rng.chance(0.1)) {
    // Random bytes: whatever the strict decoder accepts must be the one encoding of that value.
    const noise = concat([0x30, 6], [0x02, 1, rng.int(0, 255), 0x02, 1, rng.int(0, 255)]);
    const decoded = derToP1363(noise, { allowRawP1363: false });
    const canonical = decoded !== null && hexEncode(p1363ToDer(decoded)!) === hexEncode(noise);
    return { id: "der/noise", seed, kind: "der", input: { sig: hexEncode(noise), allowRaw: false }, want: canonical ? `ok:${hexEncode(decoded!)}` : "bad_encoding" };
  }
  const [name, broken] = mutateDer(rng, sig);
  return { id: `der/${name}`, seed, kind: "der", input: { sig: hexEncode(broken), allowRaw: false }, want: "bad_encoding" };
}

const CHALLENGE = "Y2hhbGxlbmdlLWZvci1mdXp6aW5nLW1hbmRhdGUtcm9vdHM";
const OPTIONS = { expectedChallenge: CHALLENGE, expectedRpId: RP_ID, expectedOrigin: ORIGIN };

async function webauthnCase(key: Key, id: string, authData: Uint8Array, clientData: string | Uint8Array, want: string | undefined, seed?: number): Promise<SeededCase> {
  return {
    id: `webauthn/${id}`,
    ...(seed === undefined ? {} : { seed }),
    kind: "webauthn",
    input: { assertion: await forgeAssertion(key, { authData, clientData }), jwk: key.jwk, options: OPTIONS },
    ...(want === undefined ? {} : { want }),
  };
}

/** All 256 flag bytes, each with the extra bytes that AT and ED announce. */
export function flagCases(key: Key): Promise<Array<SeededCase>> {
  return Promise.all(
    Array.from({ length: 256 }, async (_, flags) => {
      const tail = concat(flags & 0x40 ? new Uint8Array(55) : [], flags & 0x80 ? [0xa0] : []);
      const want = (flags & 1) === 0 ? "user_presence_required" : (flags & 4) === 0 ? "user_verification_required" : `ok:${flags}:7`;
      return webauthnCase(key, `flags ${flags}`, await authDataFor(RP_ID, flags, 7, tail), clientDataFor(CHALLENGE), want);
    }),
  );
}

const quote = JSON.stringify;

/** Correctly signed client data that a browser would never produce, or produced for another page. */
export async function clientDataCases(key: Key): Promise<Array<SeededCase>> {
  const auth = await authDataFor(RP_ID, 0x05, 7);
  const good = clientDataFor(CHALLENGE);
  const other = "b3RoZXI";
  const origins = [
    "https://fuzz.example:443", "https://fuzz.example:8443", "http://fuzz.example", "https://FUZZ.example", "https://fuzz.example/", "https://fuzz.example.",
    "https://evil.fuzz.example", "https://fuzz.example.evil.test", "https://fuzz.example@evil.test", "https://xn--fzz-hoa.example", "https://f\u00fczz.example",
    "https://f\u0443zz.example", "https://fuzz.example\u0000", " https://fuzz.example", "https://fuzz.example\u200b", "null", "android:apk-key-hash:abc",
  ];
  const plain: ReadonlyArray<readonly [string, string | Uint8Array, string | undefined]> = [
    ["valid", good, "ok"],
    ["extra members", good.replace("{", '{"crossOrigin":false,"topOrigin":"https://fuzz.example",'), "ok"],
    ["byte order mark", `\ufeff${good}`, undefined],
    ["two byte order marks", `\ufeff\ufeff${good}`, "invalid_client_data"],
    ["last challenge wrong", good.replace("}", `,"challenge":${quote(other)}}`), "challenge_mismatch"],
    ["last origin wrong", good.replace("}", ',"origin":"https://evil.test"}'), "origin_mismatch"],
    ["last type wrong", good.replace("}", ',"type":"webauthn.create"}'), "invalid_client_data_type"],
    ["escaped member name", good.replace('"origin"', '"\\u006frigin"'), "ok"],
    ["encoded surrogate", concat(utf8Encode('{"type":"webauthn.get","x":"'), [0xed, 0xa0, 0x80], utf8Encode('"}')), "invalid_client_data"],
    ["escaped lone surrogate origin", good.replace(quote(ORIGIN), '"https://fuzz.example\\ud800"'), "origin_mismatch"],
    ["overlong utf-8", concat([0xc0, 0xaf], utf8Encode(good)), "invalid_client_data"],
    ["trailing NUL", `${good}\u0000`, "invalid_client_data"],
    ["trailing text", `${good}{}`, "invalid_client_data"],
    ["array", `[${good}]`, "invalid_client_data"],
    ["__proto__ members", `{"__proto__":${good}}`, "invalid_client_data_type"],
    ["type create", clientDataFor(CHALLENGE, ORIGIN, "webauthn.create"), "invalid_client_data_type"],
    ["type case", clientDataFor(CHALLENGE, ORIGIN, "WebAuthn.get"), "invalid_client_data_type"],
    ["padded challenge", clientDataFor(`${CHALLENGE}=`), "challenge_mismatch"],
    ["challenge as array", good.replace(quote(CHALLENGE), `[${quote(CHALLENGE)}]`), "challenge_mismatch"],
    ["origin as array", good.replace(quote(ORIGIN), `[${quote(ORIGIN)}]`), "invalid_client_data"],
    ["empty origin", clientDataFor(CHALLENGE, ""), "invalid_client_data"],
  ];
  const rpIds = ["evil.example", "FUZZ.example", "fuzz.example.", "", "sub.fuzz.example"];
  return Promise.all([
    ...plain.map(([id, data, want]) => webauthnCase(key, id, auth, data, want)),
    ...origins.map((origin) => webauthnCase(key, `origin ${quote(origin)}`, auth, clientDataFor(CHALLENGE, origin), "origin_mismatch")),
    ...rpIds.map(async (rp) => webauthnCase(key, `rpId ${quote(rp)}`, await authDataFor(rp, 0x05), good, "rp_id_mismatch")),
    webauthnCase(key, "36-byte authenticator data", auth.subarray(0, 36), good, "invalid_authenticator_data"),
  ]);
}

/** Legacy roots nested far past what a recursive serializer survives, in each field that can hold an object. */
export async function deepRootCases(key: Key): Promise<Array<SeededCase>> {
  const deep = nested(20_000);
  const root = await forgeLegacyRoot(key, { a: 1 });
  const child = { jws: await forgeJws(key, { alg: "ES256" }, { parent_digest: "0", statement_sha256: root.statement_sha256 }), public_key_jwk: key.jwk };
  const roots = { payload: { ...root, payload: deep }, credentialId: { ...root, webauthn: { ...root.webauthn, credentialId: deep } } };
  return Object.entries(roots).map(([field, value]) => ({
    id: `attestation/deep ${field}`,
    kind: "attestation",
    input: { bundle: { version: "mandate-offline-proof@1", root: value, child_attestation: child }, options: { expectedRpId: RP_ID, expectedOrigin: ORIGIN } },
    want: "invalid_structure",
  }));
}

/** One random case: a DER structure, a flipped bit in a signed assertion, or a flipped bit in a JWS. */
export async function randomCase(seed: number, keys: ReadonlyArray<Key>): Promise<SeededCase> {
  const rng = createRng(seed);
  const roll = rng.next();
  if (roll < 0.6) return derCase(rng, seed);
  const key = rng.pick(keys);
  const flip = (text: string): string => {
    const bytes = base64UrlDecode(text)!;
    bytes[rng.int(0, bytes.length - 1)]! ^= 1 << rng.int(0, 7);
    return base64UrlEncode(bytes);
  };
  if (roll < 0.8) {
    const flags = rng.int(0, 255) | 0x05;
    const signed = await webauthnCase(key, "", await authDataFor(RP_ID, flags, rng.int(0, 2 ** 32 - 1), rng.bytes(rng.int(0, 64))), clientDataFor(CHALLENGE), undefined);
    const assertion = signed.input.assertion as Record<"authenticatorData" | "clientDataJSON" | "signature", string>;
    const field = rng.pick(["authenticatorData", "clientDataJSON", "signature"] as const);
    return { ...signed, id: `webauthn/bit flip in ${field}`, seed, input: { ...signed.input, assertion: { ...assertion, [field]: flip(assertion[field]) } }, want: "refused" };
  }
  const parts = (await forgeJws(key, { alg: "ES256", typ: "t" }, { n: rng.int(0, 1e9), s: hexEncode(rng.bytes(rng.int(0, 40))) })).split(".");
  const at = rng.int(0, 2);
  parts[at] = flip(parts[at]!);
  return { id: `jws/bit flip in part ${at}`, seed, kind: "jws", input: { jws: parts.join("."), jwk: key.jwk, typ: "t" }, want: "refused" };
}
