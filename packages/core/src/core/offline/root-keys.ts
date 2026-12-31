/**
 * Decides whether the passkey that signed an offline proof's root is one the deployer enrolled.
 * A proof carries its own root key, so a valid signature alone does not say whose it is.
 */

import type { MandatePrincipal } from "../claims/index.js";
import { normalizeP256PublicJwk, type P256PublicJwk } from "../crypto/index.js";

/** What a key lookup receives. `principal` is signed; `credentialId` is not, so use it only to find keys. */
export interface RootKeyLookup {
  readonly credentialId: string;
  readonly principal: MandatePrincipal;
}

/** The passkeys allowed to sign a root: a list, or a lookup that returns the candidates for one root. */
export type EnrolledRootKeys =
  | ReadonlyArray<P256PublicJwk>
  | ((root: RootKeyLookup) => ReadonlyArray<P256PublicJwk> | Promise<ReadonlyArray<P256PublicJwk>>);

export interface RootKeyPolicy {
  /**
   * Passkeys allowed to sign a mandate root. Any other root is refused with `root_key_not_enrolled`.
   * Required, unless `allowUnenrolledRoot` is `true`: with neither, every root is refused.
   */
  readonly enrolledRootKeys?: EnrolledRootKeys;
  /**
   * Accept a root signed by ANY passkey (default false). Anyone can then sign themselves any scope, so use it
   * only where the result grants nothing. Ignored when `enrolledRootKeys` is set.
   */
  readonly allowUnenrolledRoot?: boolean;
}

/** Return why the root's signer is refused, or `null`. `signer` must be the key that verified the root. */
export async function refuseRootKey(
  signer: P256PublicJwk,
  root: RootKeyLookup,
  { enrolledRootKeys: enrolled, allowUnenrolledRoot }: RootKeyPolicy,
): Promise<string | null> {
  if (enrolled === undefined) {
    return allowUnenrolledRoot === true
      ? null
      : "No enrolled passkeys are configured: set enrolledRootKeys, or allowUnenrolledRoot to accept any passkey";
  }
  try {
    const keys = typeof enrolled === "function" ? await enrolled(root) : enrolled;
    const match = keys.some((raw) => {
      const key = normalizeP256PublicJwk(raw);
      return key !== null && key.x === signer.x && key.y === signer.y;
    });
    if (match) return null;
  } catch {
    // A lookup that throws, or anything but a list, enrols nobody.
  }
  return "Mandate root was not signed by an enrolled passkey";
}
