import { describe, expect, test } from "bun:test";
import {
  computeArgvSha256,
  derToP1363,
  exportPublicJwk,
  generateP256KeyPair,
  normalizeP256PublicJwk,
  p1363ToDer,
  sha256,
  signCompactEs256Jws,
  verifyCompactEs256Jws,
  verifyWebAuthnAssertion,
} from "../packages/core/src/core/crypto/index.js";
import { base64UrlEncode, utf8Encode } from "../packages/core/src/core/encoding/index.js";
import { shortDerSignature } from "./support/short-der-signature.js";

describe("crypto", () => {
  // admits: algorithmic: ASN.1 DER parsing handles variable-length limbs, leading 0x00 high-bit padding, and rejects malformed or trailing bytes.
  test("derToP1363 and p1363ToDer round-trip high-bit and short limbs and reject malformed DER", () => {
    // High-bit r (0x80...) and short s (0x00, 0x00, ..., 0x05)
    const raw = new Uint8Array(64);
    raw[0] = 0x80;
    raw[31] = 0x11;
    raw[63] = 0x05;

    const der = p1363ToDer(raw);
    expect(der).not.toBeNull();
    expect(der![0]).toBe(0x30);
    expect(derToP1363(der!, { allowRawP1363: false })).toEqual(raw);

    // Reject trailing garbage byte
    const withTrailing = new Uint8Array(der!.length + 1);
    withTrailing.set(der!);
    withTrailing[der!.length] = 0x00;
    expect(derToP1363(withTrailing, { allowRawP1363: false })).toBeNull();

    // Reject negative integer (high bit set without leading 0x00)
    const negative = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]);
    expect(derToP1363(negative, { allowRawP1363: false })).toBeNull();

    // Reject non-minimal leading zero
    const nonMinimal = new Uint8Array([0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01]);
    expect(derToP1363(nonMinimal, { allowRawP1363: false })).toBeNull();

    // Reject all-zero r in raw P1363
    const zeroR = new Uint8Array(64);
    zeroR[63] = 1;
    expect(derToP1363(zeroR, { allowRawP1363: true })).toBeNull();
    expect(p1363ToDer(zeroR)).toBeNull();
  });

  // admits: algorithmic: a DER signature with two 29-byte limbs is 64 bytes, so length alone cannot tell it from raw r || s.
  test("derToP1363 parses 64-byte DER before the opt-in raw fallback", async () => {
    const { der, raw } = await shortDerSignature(utf8Encode("message"));
    expect(der.length).toBe(64);
    expect(derToP1363(der)).toEqual(raw as Uint8Array<ArrayBuffer>);
    expect(derToP1363(der, { allowRawP1363: true })).toEqual(raw as Uint8Array<ArrayBuffer>);

    const malformed = Uint8Array.from(der);
    malformed[3] = malformed[3]! + 1;
    expect(derToP1363(malformed)).toBeNull();

    expect(derToP1363(raw)).toBeNull();
    expect(derToP1363(raw, { allowRawP1363: true })).toEqual(raw as Uint8Array<ArrayBuffer>);
  });

  // admits: boundary-io: exercises real WebCrypto P-256 key export, public-key sanitization rejecting private scalar d, and ES256 JWS sign/verify.
  test("signCompactEs256Jws and verifyCompactEs256Jws verify valid JWS and reject alg/typ/payload/signature tampering", async () => {
    const kp = await generateP256KeyPair();
    const pub = await exportPublicJwk(kp.publicKey);
    const privExported = await crypto.subtle.exportKey("jwk", kp.privateKey);
    // Reject private key material where public JWK is expected
    expect(normalizeP256PublicJwk(privExported)).toBeNull();

    const jws = await signCompactEs256Jws({ hello: "world", n: 42 }, kp.privateKey, { typ: "mandate-link+jws" });
    const ok = await verifyCompactEs256Jws(jws, pub, { expectedTyp: "mandate-link+jws" });
    expect(ok.ok).toBe(true);

    // Wrong typ
    const wrongTyp = await verifyCompactEs256Jws(jws, pub, { expectedTyp: "mandate-use+jws" });
    expect(wrongTyp.ok).toBe(false);
    if (!wrongTyp.ok) expect(wrongTyp.code).toBe("unsupported_alg");

    // alg=none downgrade attempt
    const parts = jws.split(".");
    const noneHdr = base64UrlEncode(utf8Encode(JSON.stringify({ alg: "none", typ: "mandate-link+jws" })));
    const downgraded = await verifyCompactEs256Jws(`${noneHdr}.${parts[1]}.${parts[2]}`, pub);
    expect(downgraded.ok).toBe(false);
    if (!downgraded.ok) expect(downgraded.code).toBe("unsupported_alg");

    // Tampered payload
    const badPayload = base64UrlEncode(utf8Encode(JSON.stringify({ hello: "tampered", n: 42 })));
    const tampered = await verifyCompactEs256Jws(`${parts[0]}.${badPayload}.${parts[2]}`, pub);
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) expect(tampered.code).toBe("invalid_signature");
  });

  // admits: boundary-io: exercises real WebCrypto ECDSA P-256 verification over WebAuthn authenticatorData || SHA-256(clientDataJSON) with DER signatures and flag checks.
  test("verifyWebAuthnAssertion verifies DER-signed WebAuthn assertion and rejects UP=0, UV=0, wrong rpId, wrong origin, wrong type", async () => {
    const kp = await generateP256KeyPair();
    const pub = await exportPublicJwk(kp.publicKey);
    const rpId = "example.com";
    const origin = "https://example.com";
    const challenge = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    async function mintAssertion(flags: number, opts?: { rp?: string; type?: string; origin?: string }) {
      const rpHash = await sha256(opts?.rp ?? rpId);
      const authData = new Uint8Array(37);
      authData.set(rpHash, 0);
      authData[32] = flags;
      new DataView(authData.buffer).setUint32(33, 7, false);
      const clientData = utf8Encode(
        JSON.stringify({ type: opts?.type ?? "webauthn.get", challenge, origin: opts?.origin ?? origin }),
      );
      const cdHash = await sha256(clientData);
      const signed = new Uint8Array(authData.length + cdHash.length);
      signed.set(authData, 0);
      signed.set(cdHash, authData.length);
      const rawSig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, signed));
      const derSig = p1363ToDer(rawSig)!;
      return {
        rpId,
        authenticatorData: base64UrlEncode(authData),
        clientDataJSON: base64UrlEncode(clientData),
        signature: base64UrlEncode(derSig),
      };
    }

    const valid = await verifyWebAuthnAssertion(await mintAssertion(0x05), pub, {
      expectedChallenge: challenge,
      expectedRpId: rpId,
      expectedOrigin: origin,
    });
    expect(valid.ok).toBe(true);
    if (valid.ok) expect(valid.signCount).toBe(7);

    const noUp = await verifyWebAuthnAssertion(await mintAssertion(0x04), pub, { expectedChallenge: challenge });
    expect(noUp.ok).toBe(false);
    if (!noUp.ok) expect(noUp.code).toBe("user_presence_required");

    const noUv = await verifyWebAuthnAssertion(await mintAssertion(0x01), pub, { expectedChallenge: challenge });
    expect(noUv.ok).toBe(false);
    if (!noUv.ok) expect(noUv.code).toBe("user_verification_required");

    const badRp = await verifyWebAuthnAssertion(await mintAssertion(0x05, { rp: "evil.example" }), pub, {
      expectedChallenge: challenge,
      expectedRpId: rpId,
    });
    expect(badRp.ok).toBe(false);
    if (!badRp.ok) expect(badRp.code).toBe("rp_id_mismatch");

    const badOrigin = await verifyWebAuthnAssertion(await mintAssertion(0x05, { origin: "https://evil.example" }), pub, {
      expectedChallenge: challenge,
      expectedOrigin: origin,
    });
    expect(badOrigin.ok).toBe(false);
    if (!badOrigin.ok) expect(badOrigin.code).toBe("origin_mismatch");

    const badType = await verifyWebAuthnAssertion(await mintAssertion(0x05, { type: "webauthn.create" }), pub, {
      expectedChallenge: challenge,
    });
    expect(badType.ok).toBe(false);
    if (!badType.ok) expect(badType.code).toBe("invalid_client_data_type");
  });

  // admits: algorithmic: canonical argv_sha256 distinguishes argument boundary splits that naive string concatenation would collide.
  test("computeArgvSha256 distinguishes argument boundaries", async () => {
    const a = await computeArgvSha256(["git", "commit", "-m", "hello world"]);
    const b = await computeArgvSha256(["git", "commit", "-m", "hello", "world"]);
    expect(a.length).toBe(64);
    expect(a).not.toBe(b);
  });
});
