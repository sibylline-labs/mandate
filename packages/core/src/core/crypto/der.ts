/**
 * Strict ASN.1 DER <-> IEEE P1363 conversion for ECDSA P-256 signatures.
 *
 * WebAuthn authenticators return ASN.1 DER (`SEQUENCE { r INTEGER, s INTEGER }`),
 * whereas WebCrypto `SubtleCrypto.verify("ECDSA")` and RFC 7515 ES256 JWS use
 * raw 64-byte IEEE P1363 (`r || s`, each 32 bytes big-endian).
 */

const isAllZero = (bytes: Uint8Array): boolean => {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) return false;
  }
  return true;
};

interface ParsedInteger {
  readonly value: Uint8Array;
  readonly nextOffset: number;
}

function readDerInteger(der: Uint8Array, offset: number): ParsedInteger | null {
  if (offset + 2 > der.length || der[offset] !== 0x02) return null;
  const len = der[offset + 1]!;
  if (len === 0 || (len & 0x80) !== 0) return null;
  const start = offset + 2;
  const end = start + len;
  if (end > der.length) return null;

  const raw = der.subarray(start, end);
  // Reject negative integers and non-minimal leading zeroes.
  if ((raw[0]! & 0x80) !== 0) return null;
  if (raw.length > 1 && raw[0] === 0x00 && (raw[1]! & 0x80) === 0) return null;

  const trimmed = raw[0] === 0x00 ? raw.subarray(1) : raw;
  if (trimmed.length === 0 || trimmed.length > 32 || isAllZero(trimmed)) return null;
  return { value: trimmed, nextOffset: end };
}

function parseDerSignature(sig: Uint8Array): Uint8Array<ArrayBuffer> | null {
  if (sig.length < 8 || sig[0] !== 0x30) return null;
  const seqLen = sig[1]!;
  if ((seqLen & 0x80) !== 0 || 2 + seqLen !== sig.length) return null;

  const r = readDerInteger(sig, 2);
  if (r === null) return null;
  const s = readDerInteger(sig, r.nextOffset);
  if (s === null || s.nextOffset !== sig.length) return null;

  const out = new Uint8Array(new ArrayBuffer(64));
  out.set(r.value, 32 - r.value.length);
  out.set(s.value, 64 - s.value.length);
  return out;
}

/**
 * Convert an ASN.1 DER ECDSA P-256 signature into a 64-byte IEEE P1363
 * `Uint8Array<ArrayBuffer>`, or `null` when malformed.
 *
 * DER is always tried first, because a DER signature with short limbs is also 64 bytes long.
 * With `allowRawP1363: true`, a 64-byte input that is not valid DER is taken as raw `r || s`.
 */
export function derToP1363(sig: Uint8Array, options?: { readonly allowRawP1363?: boolean }): Uint8Array<ArrayBuffer> | null {
  const parsed = parseDerSignature(sig);
  if (parsed !== null || options?.allowRawP1363 !== true || sig.length !== 64) return parsed;
  if (isAllZero(sig.subarray(0, 32)) || isAllZero(sig.subarray(32, 64))) return null;
  const copy = new Uint8Array(new ArrayBuffer(64));
  copy.set(sig);
  return copy;
}

function encodeDerInteger(limb: Uint8Array): Uint8Array {
  let start = 0;
  while (start < limb.length - 1 && limb[start] === 0) start++;
  const trimmed = limb.subarray(start);
  const needsPad = (trimmed[0]! & 0x80) !== 0;
  const out = new Uint8Array(2 + trimmed.length + (needsPad ? 1 : 0));
  out[0] = 0x02;
  out[1] = trimmed.length + (needsPad ? 1 : 0);
  if (needsPad) {
    out[2] = 0x00;
    out.set(trimmed, 3);
  } else {
    out.set(trimmed, 2);
  }
  return out;
}

/**
 * Convert a 64-byte IEEE P1363 ECDSA P-256 signature into minimal ASN.1 DER.
 * Returns `null` if the input is not 64 bytes or has a zero `r` or `s`.
 */
export function p1363ToDer(raw: Uint8Array): Uint8Array<ArrayBuffer> | null {
  if (raw.length !== 64) return null;
  const r = raw.subarray(0, 32);
  const s = raw.subarray(32, 64);
  if (isAllZero(r) || isAllZero(s)) return null;
  const rDer = encodeDerInteger(r);
  const sDer = encodeDerInteger(s);
  const out = new Uint8Array(new ArrayBuffer(2 + rDer.length + sDer.length));
  out[0] = 0x30;
  out[1] = rDer.length + sDer.length;
  out.set(rDer, 2);
  out.set(sDer, 2 + rDer.length);
  return out;
}
