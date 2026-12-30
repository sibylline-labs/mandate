/**
 * Fail-closed runtime validators over `unknown` for Mandate wire claims and bounds.
 */

import { isP256PublicJwk } from "../crypto/index.js";
import { isUlid } from "../encoding/index.js";
import { holdsMandateBearer } from "../errors/index.js";
import { isCanonicalScope, MANDATE_MAX_SCOPES } from "../scope/index.js";
import { closedKeys, hasOnlyKeys, PUBLIC_JWK_KEYS } from "./closed.js";
import {
  MANDATE_MAX_DEPTH,
  MANDATE_MAX_USES,
  type MandateChildTerms,
  type MandateCnf,
  type MandateMemberPrincipal,
  type MandatePrincipal,
  type MandateRequestTerms,
  type MandateRootRequest,
  type MandateSessionPrincipal,
  type MandateUseGranted,
  type MandateStamp,
  type WebAuthnAssertion,
} from "./types.js";

const DIGEST_RE = /^[A-Za-z0-9_-]{43}$/;
const ISSUER_RE = /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?$/;
const SESSION_RE = /^[A-Za-z0-9_:.-]{1,128}$/;
const MEMBER_RE = /^[A-Za-z0-9_:.-]{1,128}$/;
const B64URL_RE = /^[A-Za-z0-9_-]{1,8192}$/;
const JWS_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const SIGN_URL_RE = /^https:\/\/[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?(?:\/[A-Za-z0-9._~/-]*)?$/;
const MAX_NUMERIC_DATE = 253_402_300_799;

const MEMBER_KEYS = closedKeys<MandateMemberPrincipal>({ _tag: true, member_id: true });
const SESSION_KEYS = closedKeys<MandateSessionPrincipal>({ _tag: true, session_id: true });
const CNF_KEYS = closedKeys<MandateCnf>({ jwk: true });
const ASSERTION_KEYS = closedKeys<WebAuthnAssertion>({
  credential_id: true,
  client_data_json: true,
  authenticator_data: true,
  signature: true,
  user_handle: true,
});
const ROOT_REQUEST_KEYS = closedKeys<MandateRootRequest>({
  request_id: true,
  iat: true,
  exp: true,
  max_depth: true,
  max_uses: true,
  scopes: true,
  principal: true,
  cnf: true,
});
const REQUEST_TERMS_KEYS = closedKeys<MandateRequestTerms>({ exp: true, max_depth: true, max_uses: true, scopes: true });
const CHILD_TERMS_KEYS = closedKeys<MandateChildTerms>({
  exp: true,
  max_depth: true,
  max_uses: true,
  scopes: true,
  principal: true,
});
/** A granted use is a stamp by type, so its two extra fields are declared here too. */
const STAMP_KEYS = closedKeys<MandateUseGranted>({
  id: true,
  use_id: true,
  root_id: true,
  scope: true,
  chain_digest: true,
  attestation: true,
  _tag: true,
  used_at: true,
});

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

export const isMandateId = (v: unknown): v is string => isUlid(v);
export const isMandateDigest = (v: unknown): v is string => typeof v === "string" && DIGEST_RE.test(v);
export const isMandateIssuer = (v: unknown): v is string => typeof v === "string" && v.length <= 255 && ISSUER_RE.test(v);
export const isMandateSessionId = (v: unknown): v is string => typeof v === "string" && SESSION_RE.test(v);

export const isNumericDate = (v: unknown): v is number =>
  typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= MAX_NUMERIC_DATE;

export const isMaxDepth = (v: unknown): v is number =>
  typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= MANDATE_MAX_DEPTH;

export const isMaxUses = (v: unknown): v is number =>
  typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= MANDATE_MAX_USES;

export function isMandateScopeList(v: unknown): v is ReadonlyArray<string> {
  return (
    Array.isArray(v) &&
    v.length >= 1 &&
    v.length <= MANDATE_MAX_SCOPES &&
    v.every((item) => isCanonicalScope(item))
  );
}

export function isMandateMemberPrincipal(v: unknown): v is MandateMemberPrincipal {
  return (
    isRecord(v) &&
    hasOnlyKeys(v, MEMBER_KEYS) &&
    v._tag === "member" &&
    typeof v.member_id === "string" &&
    MEMBER_RE.test(v.member_id)
  );
}

export function isMandatePrincipal(v: unknown): v is MandatePrincipal {
  if (isMandateMemberPrincipal(v)) return true;
  return isRecord(v) && hasOnlyKeys(v, SESSION_KEYS) && v._tag === "session" && isMandateSessionId(v.session_id);
}

export function isWebAuthnAssertion(v: unknown): v is WebAuthnAssertion {
  if (!isRecord(v) || !hasOnlyKeys(v, ASSERTION_KEYS)) return false;
  if (
    typeof v.credential_id !== "string" ||
    !B64URL_RE.test(v.credential_id) ||
    typeof v.client_data_json !== "string" ||
    !B64URL_RE.test(v.client_data_json) ||
    typeof v.authenticator_data !== "string" ||
    !B64URL_RE.test(v.authenticator_data) ||
    typeof v.signature !== "string" ||
    !B64URL_RE.test(v.signature)
  ) {
    return false;
  }
  if (v.user_handle !== undefined && (typeof v.user_handle !== "string" || !B64URL_RE.test(v.user_handle))) {
    return false;
  }
  return true;
}

export function isMandateCnf(v: unknown): v is { readonly jwk: ReturnType<typeof Object> } {
  return (
    isRecord(v) &&
    hasOnlyKeys(v, CNF_KEYS) &&
    isRecord(v.jwk) &&
    hasOnlyKeys(v.jwk, PUBLIC_JWK_KEYS) &&
    isP256PublicJwk(v.jwk)
  );
}

export function isMandateRootRequest(v: unknown): v is MandateRootRequest {
  if (!isRecord(v) || !hasOnlyKeys(v, ROOT_REQUEST_KEYS)) return false;
  if (
    typeof v.request_id !== "string" ||
    v.request_id.length === 0 ||
    v.request_id.length > 128 ||
    !isNumericDate(v.iat) ||
    !isNumericDate(v.exp) ||
    !isMaxDepth(v.max_depth) ||
    !isMaxUses(v.max_uses) ||
    !isMandateScopeList(v.scopes) ||
    !isMandateMemberPrincipal(v.principal)
  ) {
    return false;
  }
  if (v.cnf !== undefined && !isMandateCnf(v.cnf)) return false;
  return true;
}

export function isMandateRequestTerms(v: unknown): v is MandateRequestTerms {
  return (
    isRecord(v) &&
    hasOnlyKeys(v, REQUEST_TERMS_KEYS) &&
    isNumericDate(v.exp) &&
    isMaxDepth(v.max_depth) &&
    isMaxUses(v.max_uses) &&
    isMandateScopeList(v.scopes)
  );
}

export function isMandateChildTerms(v: unknown): v is MandateChildTerms {
  return (
    isRecord(v) &&
    hasOnlyKeys(v, CHILD_TERMS_KEYS) &&
    isNumericDate(v.exp) &&
    isMaxDepth(v.max_depth) &&
    isMaxUses(v.max_uses) &&
    isMandateScopeList(v.scopes) &&
    isMandatePrincipal(v.principal)
  );
}

export function isMandateStamp(v: unknown): v is MandateStamp {
  return (
    isRecord(v) &&
    hasOnlyKeys(v, STAMP_KEYS) &&
    isMandateId(v.id) &&
    isMandateId(v.use_id) &&
    isMandateId(v.root_id) &&
    isCanonicalScope(v.scope) &&
    isMandateDigest(v.chain_digest) &&
    typeof v.attestation === "string" &&
    v.attestation.length <= 4096 &&
    JWS_RE.test(v.attestation)
  );
}

export function isMandateSignUrl(v: unknown): v is string {
  return typeof v === "string" && v.length <= 2048 && !holdsMandateBearer(v) && SIGN_URL_RE.test(v);
}
