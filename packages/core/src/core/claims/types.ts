/**
 * Mandate v1 claims, request lifecycle types, and pure digest/budget functions.
 */

import { sha256Base64Url, type P256PublicJwk } from "../crypto/index.js";
import { canonicalJson, utf8Encode } from "../encoding/index.js";
import type { MandateRefusal, MandateRequestRefusal } from "../errors/index.js";

export const MANDATE_CONTRACT_VERSION = "mandate-contract/v1";
export const MANDATE_MAX_DEPTH = 16;
export const MANDATE_MAX_USES = 10_000;
export const MANDATE_REQUEST_TTL_DEFAULT = 3600;
export const MANDATE_REQUEST_TTL_MIN = 60;
export const MANDATE_REQUEST_TTL_MAX = 86_400;
export const MANDATE_REQUEST_LIST_MAX = 100;

export interface MandateMemberPrincipal {
  readonly _tag: "member";
  readonly member_id: string;
}

export interface MandateSessionPrincipal {
  readonly _tag: "session";
  readonly session_id: string;
}

export type MandatePrincipal = MandateMemberPrincipal | MandateSessionPrincipal;
export type MandateMintCaller = MandateMemberPrincipal | { readonly _tag: "agent" };

export interface MandateParentRef {
  readonly id: string;
  readonly digest: string;
}

/** Confirmation claim binding an ephemeral P-256 public key for offline chained delegation. */
export interface MandateCnf {
  readonly jwk: P256PublicJwk;
}

export interface MandateNodeClaims {
  readonly id: string;
  readonly parent: MandateParentRef | null;
  readonly root_id: string;
  readonly iat: number;
  readonly exp: number;
  readonly max_depth: number;
  readonly max_uses: number;
  readonly scopes: ReadonlyArray<string>;
  readonly principal: MandatePrincipal;
  readonly holder_session: string | null;
  readonly cnf?: MandateCnf;
}

export interface MandateNodeJwsPayload extends Omit<MandateNodeClaims, "holder_session"> {
  readonly iss?: string;
  readonly org_id?: string;
}

export interface MandateRootRequest {
  readonly request_id: string;
  readonly iat: number;
  readonly exp: number;
  readonly max_depth: number;
  readonly max_uses: number;
  readonly scopes: ReadonlyArray<string>;
  readonly principal: MandateMemberPrincipal;
  readonly cnf?: MandateCnf;
}

export interface WebAuthnAssertion {
  readonly credential_id: string;
  readonly client_data_json: string;
  readonly authenticator_data: string;
  readonly signature: string;
  readonly user_handle?: string;
}

export interface MandateMintRootRequest {
  readonly request: MandateRootRequest;
  readonly assertion: WebAuthnAssertion | null;
}

export interface MandateChildTerms {
  readonly exp: number;
  readonly max_depth: number;
  readonly max_uses: number;
  readonly scopes: ReadonlyArray<string>;
  readonly principal: MandatePrincipal;
}

export interface MandateMintChildRequest {
  readonly parent: string;
  readonly session: string;
  readonly child: MandateChildTerms;
}

export interface MandateMinted {
  readonly _tag: "minted";
  readonly mandate_id: string;
  readonly handle: string;
  readonly digest: string;
  readonly claims: MandateNodeClaims;
}

export type MandateMintResult = MandateMinted | MandateRefusal;

export interface MandateUseRequest {
  readonly handle: string;
  readonly session: string;
  readonly scope: string;
}

export interface MandateStamp {
  readonly id: string;
  readonly use_id: string;
  readonly root_id: string;
  readonly scope: string;
  readonly chain_digest: string;
  readonly attestation: string;
}

export interface MandateUseGranted extends MandateStamp {
  readonly _tag: "granted";
  readonly used_at: number;
}

export type MandateUseResult = MandateUseGranted | MandateRefusal;

export interface MandateUseAttestationPayload {
  readonly use_id: string;
  readonly mandate_id: string;
  readonly root_id: string;
  readonly scope: string;
  readonly chain_digest: string;
  readonly iat: number;
  readonly iss?: string;
  readonly org_id?: string;
}

export interface MandateUseCounter {
  readonly max_uses: number;
  readonly uses_spent: number;
}

export interface MandateRequestTerms {
  readonly exp: number;
  readonly max_depth: number;
  readonly max_uses: number;
  readonly scopes: ReadonlyArray<string>;
}

export interface MandateRequestCreate {
  readonly terms: MandateRequestTerms;
  readonly ttl_seconds?: number;
}

export interface MandateRequestCreated {
  readonly request_id: string;
  readonly sign_url: string;
  readonly claim_token: string;
  readonly expires_at: number;
}

export const MANDATE_REQUEST_STATUSES = ["pending", "signed", "claimed", "expired"] as const;
export type MandateRequestStatus = (typeof MANDATE_REQUEST_STATUSES)[number];

export const MANDATE_REQUEST_TRANSITIONS: Readonly<Record<MandateRequestStatus, ReadonlyArray<MandateRequestStatus>>> = {
  pending: ["signed", "expired"],
  signed: ["claimed", "expired"],
  claimed: [],
  expired: [],
};

export interface MandateRequestView {
  readonly request_id: string;
  readonly status: MandateRequestStatus;
  readonly terms: MandateRequestTerms;
  readonly iat: number;
  readonly expires_at: number;
  readonly mandate_id: string | null;
}

export interface MandateRequestList {
  readonly requests: ReadonlyArray<MandateRequestView>;
}

export interface MandateRequestSign {
  readonly assertion: WebAuthnAssertion;
}

export interface MandateRequestSigned {
  readonly _tag: "signed";
  readonly request_id: string;
  readonly mandate_id: string;
  readonly digest: string;
}

export type MandateRequestSignResult = MandateRequestSigned | MandateRefusal | MandateRequestRefusal;

export interface MandateClaimPending {
  readonly _tag: "pending";
  readonly request_id: string;
  readonly expires_at: number;
}

export interface MandateClaimRequest {
  readonly request_id: string;
  readonly claim_token: string;
}

export type MandateClaimResult = MandateMinted | MandateClaimPending | MandateRefusal | MandateRequestRefusal;

/** Base64url SHA-256 over canonical node claims with `holder_session` excluded. */
export function mandateNodeDigest(claims: MandateNodeClaims): Promise<string> {
  const { holder_session: _holder, ...signed } = claims;
  return sha256Base64Url(canonicalJson(signed));
}

/** Base64url SHA-256 over the canonical array of node digests (root first). */
export function mandateChainDigest(digests: ReadonlyArray<string>): Promise<string> {
  return sha256Base64Url(canonicalJson(digests));
}

/** Exact UTF-8 bytes of a canonical `MandateRootRequest`. */
export function canonicalRootRequestBytes(request: MandateRootRequest): Uint8Array<ArrayBuffer> {
  return utf8Encode(canonicalJson(request));
}

/** WebAuthn challenge digest: base64url SHA-256 of `canonicalRootRequestBytes(request)`. */
export function rootRequestDigest(request: MandateRootRequest): Promise<string> {
  return sha256Base64Url(canonicalRootRequestBytes(request));
}

/**
 * Pin a child's principal to the authenticated caller: a member caller's own member
 * principal, or an agent caller's presenting session. Returns `null` on mismatch.
 */
export function pinChildPrincipal(
  caller: MandateMintCaller,
  session: string,
  requested: MandatePrincipal,
): MandatePrincipal | null {
  const pinned: MandatePrincipal =
    caller._tag === "member" ? { _tag: "member", member_id: caller.member_id } : { _tag: "session", session_id: session };
  return canonicalJson(requested) === canonicalJson(pinned) ? pinned : null;
}

/** Extract the public `MandateStamp` fields from a granted use. */
export function mandateStampOf(granted: MandateUseGranted): MandateStamp {
  const { id, use_id, root_id, scope, chain_digest, attestation } = granted;
  return { id, use_id, root_id, scope, chain_digest, attestation };
}

/** Minimum `max_uses - uses_spent` over a node and its ancestors, floored at 0 (fail closed). */
export function mandateRemainingUses(chain: ReadonlyArray<MandateUseCounter>): number {
  const valid = (n: number) => Number.isSafeInteger(n) && n >= 0;
  if (chain.length === 0 || !chain.every((c) => valid(c.max_uses) && valid(c.uses_spent))) return 0;
  return Math.max(0, Math.min(...chain.map((c) => c.max_uses - c.uses_spent)));
}

/** Return `true` when `from -> to` is a valid request lifecycle transition. */
export function mandateRequestTransitionAllowed(from: MandateRequestStatus, to: MandateRequestStatus): boolean {
  if (!Object.hasOwn(MANDATE_REQUEST_TRANSITIONS, from)) return false;
  return MANDATE_REQUEST_TRANSITIONS[from].includes(to);
}

/** Compute effective request status at `now` (epoch seconds), failing closed on non-finite timestamps. */
export function mandateRequestStatusAt(
  row: { readonly status: MandateRequestStatus; readonly expires_at: number },
  now: number,
): MandateRequestStatus {
  const lapsed = !Number.isFinite(now) || !Number.isFinite(row.expires_at) || now >= row.expires_at;
  return lapsed && mandateRequestTransitionAllowed(row.status, "expired") ? "expired" : row.status;
}

/** Compose the `MandateRootRequest` a signer signs for a pending request. */
export function mandateRootRequestOf(
  request: { readonly request_id: string; readonly iat: number; readonly terms: MandateRequestTerms },
  signer: MandateMemberPrincipal,
): MandateRootRequest {
  const { exp, max_depth, max_uses, scopes } = request.terms;
  return { request_id: request.request_id, iat: request.iat, exp, max_depth, max_uses, scopes, principal: signer };
}
