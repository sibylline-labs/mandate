/**
 * Decides whether the passkey that signed an offline proof's root is one the deployer enrolled.
 * A proof carries its own root key, so a valid signature alone does not say whose it is.
 */

import {
  normalizeP256PublicJwk,
  type MandateOfflineProof,
  type MandatePrincipal,
  type P256PublicJwk,
} from "@sibylline-labs/mandate";

/** What a key lookup receives. `principal` is signed; `credentialId` is not, so use it only to find keys. */
export interface RootKeyLookup {
  readonly credentialId: string;
  readonly principal: MandatePrincipal;
}

/** The passkeys allowed to sign a root: a list, or a lookup that returns the candidates for one root. */
export type EnrolledRootKeys =
  | ReadonlyArray<P256PublicJwk>
  | ((root: RootKeyLookup) => ReadonlyArray<P256PublicJwk> | Promise<ReadonlyArray<P256PublicJwk>>);

/** `proof` must have passed `verifyOfflineProof`. A lookup that throws, or anything but a list, enrols nobody. */
export async function isRootKeyEnrolled(proof: unknown, enrolled: EnrolledRootKeys): Promise<boolean> {
  const { public_key_jwk: signer, request, webauthn } = (proof as MandateOfflineProof).root;
  try {
    const keys = typeof enrolled === "function"
      ? await enrolled({ credentialId: webauthn.credentialId, principal: request.principal })
      : enrolled;
    return keys.some((raw) => {
      const key = normalizeP256PublicJwk(raw);
      return key !== null && key.x === signer.x && key.y === signer.y;
    });
  } catch {
    return false;
  }
}
