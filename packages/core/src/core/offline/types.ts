/**
 * Types for Tier 1 stateless offline proofs (`mandate-proof@1`) and
 * compatibility attestation bundles (`mandate-offline-proof@1`).
 */

import type { MandateCnf, MandatePrincipal, MandateRootRequest } from "../claims/index.js";
import type { P256PublicJwk } from "../crypto/index.js";
import type { OfflineErrorCode } from "../errors/index.js";
import type { MandateNarrowsCtx } from "../scope/index.js";
import type { RootKeyPolicy } from "./root-keys.js";

export const MANDATE_OFFLINE_PROOF_VERSION = "mandate-proof@1" as const;
export const MANDATE_LEGACY_PROOF_VERSION = "mandate-offline-proof@1" as const;
export const MANDATE_LINK_JWS_TYP = "mandate-link+jws" as const;

export interface MandateOfflineWebAuthn {
  readonly rpId?: string;
  readonly credentialId: string;
  readonly authenticatorData: string;
  readonly clientDataJSON: string;
  readonly signature: string;
}

export interface MandateOfflineRoot {
  readonly request: MandateRootRequest;
  readonly public_key_jwk: P256PublicJwk;
  readonly webauthn: MandateOfflineWebAuthn;
}

export interface MandateOfflineLinkPayload {
  readonly parent_digest: string;
  readonly iat: number;
  readonly exp: number;
  readonly max_depth: number;
  readonly max_uses: number;
  readonly scopes: ReadonlyArray<string>;
  readonly cnf?: MandateCnf;
  readonly principal?: MandatePrincipal;
}

/**
 * Tier 1 stateless offline proof bundle (`mandate-proof@1`).
 *
 * Security boundary: stateless offline verification cannot enforce cross-process
 * `max_uses` accounting or pre-expiry instant revocation without shared state.
 */
export interface MandateOfflineProof {
  readonly version: typeof MANDATE_OFFLINE_PROOF_VERSION;
  readonly root: MandateOfflineRoot;
  readonly links: ReadonlyArray<string>;
}

export interface VerifyCheck {
  readonly name: string;
  readonly ok: boolean;
  readonly detail: string;
}

export interface VerifyOfflineProofOptions extends MandateNarrowsCtx, RootKeyPolicy {
  /** Expected relying-party ID; defaults to `root.webauthn.rpId` if present. */
  readonly expectedRpId?: string;
  /** Expected WebAuthn origin (`clientData.origin`). */
  readonly expectedOrigin?: string;
  /** Current UNIX epoch seconds for expiry checks (defaults to wall clock). */
  readonly now?: number;
  /** Optional action scope that the leaf mandate must cover via `narrows()`. */
  readonly requiredScope?: string;
  /** Accept a 64-byte raw P1363 WebAuthn signature when it is not valid ASN.1 DER (default false). */
  readonly allowRawP1363?: boolean;
}

export interface EffectiveLeafTerms {
  readonly iat: number;
  readonly exp: number;
  readonly max_depth: number;
  readonly max_uses: number;
  readonly scopes: ReadonlyArray<string>;
  readonly cnf?: MandateCnf;
  readonly principal?: MandatePrincipal;
}

export type VerifyOfflineProofResult =
  | {
      readonly ok: true;
      readonly checks: ReadonlyArray<VerifyCheck>;
      readonly rootDigest: string;
      readonly chainDigest: string;
      readonly depth: number;
      readonly root: MandateRootRequest;
      readonly links: ReadonlyArray<MandateOfflineLinkPayload>;
      readonly leaf: EffectiveLeafTerms;
      readonly coveredBy: string | null;
    }
  | {
      readonly ok: false;
      readonly code: OfflineErrorCode;
      readonly detail: string;
      readonly checks: ReadonlyArray<VerifyCheck>;
    };

export interface AttenuateOfflineTerms {
  readonly scopes: ReadonlyArray<string>;
  readonly exp?: number;
  readonly max_depth?: number;
  readonly max_uses?: number;
  readonly cnf?: MandateCnf;
  readonly principal?: MandatePrincipal;
  readonly iat?: number;
}

export type AttenuateOfflineResult =
  | {
      readonly ok: true;
      readonly proof: MandateOfflineProof;
      readonly linkJws: string;
      readonly parentDigest: string;
      readonly linkDigest: string;
    }
  | {
      readonly ok: false;
      readonly code: OfflineErrorCode;
      readonly detail: string;
    };

export interface LegacyAttestationBundle {
  readonly version: typeof MANDATE_LEGACY_PROOF_VERSION;
  readonly root: {
    readonly payload: Record<string, unknown>;
    readonly statement_sha256: string;
    readonly public_key_jwk: P256PublicJwk;
    readonly webauthn: MandateOfflineWebAuthn;
  };
  readonly child_attestation?: {
    readonly jws: string;
    readonly public_key_jwk: P256PublicJwk;
  };
}

export type VerifyAttestationResult =
  | {
      readonly ok: true;
      readonly checks: ReadonlyArray<VerifyCheck>;
      readonly rootPayload: Record<string, unknown>;
      readonly childPayload: Record<string, unknown> | null;
    }
  | {
      readonly ok: false;
      readonly code: OfflineErrorCode;
      readonly detail: string;
      readonly checks: ReadonlyArray<VerifyCheck>;
    };
