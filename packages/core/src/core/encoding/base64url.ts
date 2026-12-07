/**
 * Pure WebCrypto-safe UTF-8, unpadded base64url (RFC 4648 Section 5), and hex codecs.
 * All decoders fail closed and return `null` on malformed input.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;
const HEX_RE = /^[0-9a-fA-F]*$/;

/** Encode a UTF-8 string into a freshly backed `Uint8Array<ArrayBuffer>`. */
export function utf8Encode(text: string): Uint8Array<ArrayBuffer> {
  const encoded = textEncoder.encode(text);
  const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  out.set(encoded);
  return out;
}

/** Decode strict UTF-8 bytes to string, or `null` on invalid byte sequences. */
export function utf8Decode(bytes: Uint8Array): string | null {
  try {
    return textDecoder.decode(bytes);
  } catch {
    return null;
  }
}

/** Encode raw bytes as unpadded base64url. */
export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Decode strict unpadded base64url into raw bytes, or `null` on invalid input.
 * Rejects padding, whitespace, invalid lengths, and non-canonical trailing bits.
 */
export function base64UrlDecode(text: string): Uint8Array<ArrayBuffer> | null {
  if (!BASE64URL_RE.test(text) || text.length % 4 === 1) return null;
  if (text.length === 0) return new Uint8Array(new ArrayBuffer(0));
  const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const bytes = new Uint8Array(new ArrayBuffer(binary.length));
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return base64UrlEncode(bytes) === text ? bytes : null;
  } catch {
    return null;
  }
}

/** Encode raw bytes as lowercase hexadecimal. */
export function hexEncode(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

/** Decode even-length hexadecimal string into raw bytes, or `null` on invalid input. */
export function hexDecode(hex: string): Uint8Array<ArrayBuffer> | null {
  if (hex.length % 2 !== 0 || !HEX_RE.test(hex)) return null;
  const out = new Uint8Array(new ArrayBuffer(hex.length / 2));
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
