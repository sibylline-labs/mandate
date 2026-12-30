/**
 * Closed key sets for wire payloads.
 *
 * A signed key the verifier does not know may be a constraint the signer relied on, so parsers
 * refuse it instead of dropping it. Imported by path inside `core/`; not part of the public API.
 */

import type { P256PublicJwk } from "../crypto/index.js";

/** Build a key set for `T`. The compiler requires exactly the keys `T` declares, optional ones included. */
export function closedKeys<T>(keys: Readonly<Record<keyof T, true>>): ReadonlySet<string> {
  return new Set(Object.keys(keys));
}

/** Return `true` when every own key of `value` is in `allowed`. */
export function hasOnlyKeys(value: Readonly<Record<string, unknown>>, allowed: ReadonlySet<string>): boolean {
  return Object.keys(value).every((key) => allowed.has(key));
}

/** Members a public JWK may carry inside a proof. Issuer JWKS entries stay open, as RFC 7517 requires. */
export const PUBLIC_JWK_KEYS = closedKeys<P256PublicJwk>({
  kty: true,
  crv: true,
  x: true,
  y: true,
  kid: true,
  alg: true,
  use: true,
});

/** JOSE header members `mandate-link+jws` and `mandate-pop+jws` may carry. */
export const PROOF_JWS_HEADER_KEYS: ReadonlySet<string> = new Set(["alg", "typ", "kid"]);
