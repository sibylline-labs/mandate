/**
 * Build a valid P-256 signature whose DER form is 64 bytes long.
 *
 * That needs two 29-byte limbs, about one genuine signature in 2^47, so it cannot be found by signing
 * repeatedly. Instead the signature is chosen first and the public key that accepts it is recovered:
 * Q = r^-1 (sR - eG).
 */
import { base64UrlEncode, hexEncode, p1363ToDer, sha256 } from "../../packages/core/src/index.js";

type Point = readonly [bigint, bigint] | null;

const P = 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const G: Point = [
  0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
];

const mod = (a: bigint, m: bigint): bigint => ((a % m) + m) % m;

function pow(base: bigint, exponent: bigint, m: bigint): bigint {
  let result = 1n;
  let b = mod(base, m);
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
  }
  return result;
}

const inverse = (a: bigint, m: bigint): bigint => pow(a, m - 2n, m);

function add(a: Point, b: Point): Point {
  if (a === null) return b;
  if (b === null) return a;
  if (a[0] === b[0] && mod(a[1] + b[1], P) === 0n) return null;
  const slope =
    a[0] === b[0]
      ? mod((3n * a[0] * a[0] - 3n) * inverse(2n * a[1], P), P)
      : mod((b[1] - a[1]) * inverse(b[0] - a[0], P), P);
  const x = mod(slope * slope - a[0] - b[0], P);
  return [x, mod(slope * (a[0] - x) - a[1], P)];
}

function multiply(scalar: bigint, point: Point): Point {
  let result: Point = null;
  let addend = point;
  for (let k = scalar; k > 0n; k >>= 1n) {
    if (k & 1n) result = add(result, addend);
    addend = add(addend, addend);
  }
  return result;
}

const toBytes32 = (v: bigint): Uint8Array =>
  Uint8Array.from(v.toString(16).padStart(64, "0").match(/../g)!, (h) => Number.parseInt(h, 16));

export interface ShortDerSignature {
  readonly der: Uint8Array;
  readonly raw: Uint8Array;
  readonly publicKeyJwk: { readonly kty: "EC"; readonly crv: "P-256"; readonly x: string; readonly y: string };
}

/** Return a 64-byte DER signature over `message`, and the recovered public key that verifies it. */
export async function shortDerSignature(message: Uint8Array): Promise<ShortDerSignature> {
  const e = BigInt(`0x${hexEncode(await sha256(message))}`);
  let r = 0x11n << 224n;
  let y = 0n;
  for (; ; r++) {
    const ySquared = mod(r * r * r - 3n * r + B, P);
    y = pow(ySquared, (P + 1n) / 4n, P);
    if (mod(y * y, P) === ySquared) break;
  }
  const s = (0x22n << 224n) + 7n;
  const rInverse = inverse(r, N);
  const key = add(multiply(mod(s * rInverse, N), [r, y]), multiply(mod(-e * rInverse, N), G));
  if (key === null) throw new Error("recovered the point at infinity");

  const raw = new Uint8Array(64);
  raw.set(toBytes32(r), 0);
  raw.set(toBytes32(s), 32);
  const der = p1363ToDer(raw);
  if (der === null || der.length !== 64) throw new Error("expected a 64-byte DER signature");
  return {
    der,
    raw,
    publicKeyJwk: { kty: "EC", crv: "P-256", x: base64UrlEncode(toBytes32(key[0])), y: base64UrlEncode(toBytes32(key[1])) },
  };
}
