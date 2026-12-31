/**
 * Closed error and refusal code sets for Mandate v1.
 * Every code declared here is documented in `docs/ERRORS.md`.
 */

export const MANDATE_REFUSAL_CODES = [
  "agent_root",
  "widened",
  "mandate_out_of_path",
  "revoked",
  "expired",
  "not_covered",
  "exhausted",
  "unknown_mandate",
] as const;
export type MandateRefusalCode = (typeof MANDATE_REFUSAL_CODES)[number];

export interface MandateRefusal {
  readonly _tag: "refused";
  readonly code: MandateRefusalCode;
}

export const MANDATE_REQUEST_REFUSAL_CODES = [
  "unknown_request",
  "request_expired",
  "already_signed",
  "already_claimed",
] as const;
export type MandateRequestRefusalCode = (typeof MANDATE_REQUEST_REFUSAL_CODES)[number];

export interface MandateRequestRefusal {
  readonly _tag: "request_refused";
  readonly code: MandateRequestRefusalCode;
}

export const SPEND_HOLD_REFUSAL_CODES = [
  "invalid_spend",
  "revoked",
  "expired",
  "cap_exceeded",
  "idempotency_conflict",
  "unknown_hold",
  "hold_not_active",
  "hold_expired",
  "capture_exceeds_hold",
] as const;
export type SpendHoldRefusalCode = (typeof SPEND_HOLD_REFUSAL_CODES)[number];

export interface SpendHoldRefusal {
  readonly _tag: "refused";
  readonly code: SpendHoldRefusalCode;
}

export const OFFLINE_ERROR_CODES = [
  "invalid_format",
  "invalid_structure",
  "digest_mismatch",
  "invalid_client_data",
  "invalid_client_data_type",
  "challenge_mismatch",
  "origin_mismatch",
  "invalid_authenticator_data",
  "user_presence_required",
  "user_verification_required",
  "rp_id_mismatch",
  "invalid_public_key",
  "invalid_signature",
  "bad_jws",
  "unsupported_alg",
  "chain_link_broken",
  "depth_exceeded",
  "widened",
  "expired",
  "not_covered",
  "direct_root_only",
  "scope_unregistered",
  "missing_cnf_jwk",
  "root_key_not_enrolled",
  "argv_sha256_mismatch",
] as const;
export type OfflineErrorCode = (typeof OFFLINE_ERROR_CODES)[number];

export const HTTP_POP_ERROR_CODES = [
  "missing_proof",
  "missing_pop",
  "invalid_pop",
  "pop_invalid_signature",
  "pop_chain_mismatch",
  "pop_request_mismatch",
  "pop_body_mismatch",
  "pop_expired",
  "pop_replayed",
  "invalid_http_request",
  "scope_mapping_failed",
] as const;
export type HttpPopErrorCode = (typeof HTTP_POP_ERROR_CODES)[number];
export type VerifyHttpErrorCode = OfflineErrorCode | HttpPopErrorCode;

export const MANDATE_STAMP_REFUSALS = [
  "jwks_unavailable",
  "malformed",
  "unknown_key",
  "bad_signature",
  "stamp_mismatch",
] as const;
export type MandateStampRefusal = (typeof MANDATE_STAMP_REFUSALS)[number];

export const MANDATE_STAMP_REFUSAL_TEXT: Readonly<Record<MandateStampRefusal, string>> = {
  jwks_unavailable: "the issuer key set could not be read",
  malformed: "the attestation is not a well-formed signed token",
  unknown_key: "no issuer key matches the attestation",
  bad_signature: "the attestation's signature does not check",
  stamp_mismatch: "the signed attestation names a different use than this stamp",
};
