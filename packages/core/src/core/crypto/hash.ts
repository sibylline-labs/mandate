/**
 * Pure WebCrypto SHA-256 helpers and canonical argv pinning digest.
 */

import { base64UrlEncode, canonicalJson, hexEncode, utf8Encode } from "../encoding/index.js";

/** Compute raw 32-byte SHA-256 over UTF-8 text or raw bytes. */
export async function sha256(input: string | Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  let bytes: Uint8Array<ArrayBuffer>;
  if (typeof input === "string") {
    bytes = utf8Encode(input);
  } else {
    bytes = new Uint8Array(new ArrayBuffer(input.byteLength));
    bytes.set(input);
  }
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

/** Unpadded base64url SHA-256 (43 characters). */
export async function sha256Base64Url(input: string | Uint8Array): Promise<string> {
  return base64UrlEncode(await sha256(input));
}

/** Lowercase hexadecimal SHA-256 (64 characters). */
export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  return hexEncode(await sha256(input));
}

/**
 * Deterministic `argv_sha256` digest over an exact command vector (`[cmd, ...args]`).
 * Uses `canonicalJson(argv)` so argument boundaries are unambiguous.
 */
export async function computeArgvSha256(argv: ReadonlyArray<string>): Promise<string> {
  return sha256Hex(canonicalJson(argv));
}
