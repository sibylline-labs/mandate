import { describe, expect, test } from "bun:test";
import {
  base64UrlDecode,
  base64UrlEncode,
  canonicalJson,
  createUlidFactory,
  hexDecode,
  hexEncode,
  isUlid,
  utf8Decode,
  utf8Encode,
} from "../packages/core/src/core/encoding/index.js";

describe("encoding", () => {
  // admits: algorithmic: canonicalJson key-sorting and undefined-pruning define every cryptographic digest; types cannot verify byte-level JSON ordering.
  test("canonicalJson sorts keys recursively, drops undefined properties, and maps undefined array items to null", () => {
    const a = { z: 1, a: { c: undefined, b: [1, undefined, { y: 2, x: 3 }] } };
    const b = { a: { b: [1, null, { x: 3, y: 2 }] }, z: 1 };
    expect(canonicalJson(a)).toBe('{"a":{"b":[1,null,{"x":3,"y":2}]},"z":1}');
    expect(canonicalJson(a)).toBe(canonicalJson(b));
  });

  // admits: algorithmic: base64url decoder is a security boundary for JWS and WebAuthn parsing; types see only string and cannot enforce canonical unpadded encoding.
  test("base64UrlEncode/Decode round-trips bytes and rejects padding, invalid chars, and non-canonical trailing bits", () => {
    const sample = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
    const encoded = base64UrlEncode(sample);
    expect(encoded).not.toContain("+");
    expect(encoded).not.toContain("/");
    expect(encoded).not.toContain("=");
    expect(base64UrlDecode(encoded)).toEqual(sample);

    // Reject padding, invalid length mod 4 === 1, whitespace, non-canonical trailing bits
    expect(base64UrlDecode(`${encoded}=`)).toBeNull();
    expect(base64UrlDecode("A")).toBeNull();
    expect(base64UrlDecode("ab cd")).toBeNull();
    expect(base64UrlDecode("AB")).toBeNull(); // non-zero trailing bits for 1-byte decode
    expect(base64UrlDecode("")).toEqual(new Uint8Array(0));
  });

  // admits: algorithmic: hex and strict UTF-8 codecs reject malformed byte sequences rather than silently substituting replacement chars.
  test("hex and strict UTF-8 codecs reject odd lengths, non-hex chars, and invalid UTF-8 sequences", () => {
    const bytes = utf8Encode("mandate-v1");
    expect(utf8Decode(bytes)).toBe("mandate-v1");
    expect(utf8Decode(new Uint8Array([0xff, 0xfe]))).toBeNull();
    expect(hexDecode(hexEncode(bytes))).toEqual(bytes);
    expect(hexDecode("abc")).toBeNull();
    expect(hexDecode("zz")).toBeNull();
  });

  // admits: algorithmic: ULID generator encodes Crockford Base32 timestamps and validates strict 26-char Crockford alphabet.
  test("createUlidFactory produces monotonic-prefix Crockford ULIDs and rejects invalid alphabet chars", () => {
    const mint = createUlidFactory(() => 1_760_000_000_000);
    const id = mint();
    expect(isUlid(id)).toBe(true);
    expect(id.length).toBe(26);
    expect(isUlid("01J0000000000000000000000I")).toBe(false); // I excluded in Crockford
    expect(isUlid("01J0000000000000000000000O")).toBe(false); // O excluded in Crockford
    expect(isUlid("short")).toBe(false);
  });
});
