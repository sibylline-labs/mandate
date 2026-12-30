/**
 * Closed key sets for `mandate-proof@1` and `mandate-offline-proof@1` containers.
 */

import { closedKeys } from "../claims/closed.js";
import type {
  AttenuateOfflineTerms,
  LegacyAttestationBundle,
  MandateOfflineLinkPayload,
  MandateOfflineProof,
  MandateOfflineRoot,
  MandateOfflineWebAuthn,
} from "./types.js";

export const PROOF_KEYS = closedKeys<MandateOfflineProof>({ version: true, root: true, links: true });
export const ROOT_KEYS = closedKeys<MandateOfflineRoot>({ request: true, public_key_jwk: true, webauthn: true });
export const OFFLINE_WEBAUTHN_KEYS = closedKeys<MandateOfflineWebAuthn>({
  rpId: true,
  credentialId: true,
  authenticatorData: true,
  clientDataJSON: true,
  signature: true,
});
export const LINK_KEYS = closedKeys<MandateOfflineLinkPayload>({
  parent_digest: true,
  iat: true,
  exp: true,
  max_depth: true,
  max_uses: true,
  scopes: true,
  cnf: true,
  principal: true,
});
/** Caller input, checked so a JavaScript caller cannot lose a constraint it asked for. */
export const ATTENUATE_TERMS_KEYS = closedKeys<AttenuateOfflineTerms>({
  scopes: true,
  exp: true,
  max_depth: true,
  max_uses: true,
  cnf: true,
  principal: true,
  iat: true,
});

// `root.payload` and the child JWS payload are free-form statements returned to the caller, so they stay open.
export const BUNDLE_KEYS = closedKeys<LegacyAttestationBundle>({ version: true, root: true, child_attestation: true });
export const LEGACY_ROOT_KEYS = closedKeys<LegacyAttestationBundle["root"]>({
  payload: true,
  statement_sha256: true,
  public_key_jwk: true,
  webauthn: true,
});
export const CHILD_KEYS = closedKeys<NonNullable<LegacyAttestationBundle["child_attestation"]>>({
  jws: true,
  public_key_jwk: true,
});
