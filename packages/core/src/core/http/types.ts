/**
 * Types and wire constants for HTTP Request Proof-of-Possession (`mandate-pop+jws`).
 *
 * Binds an outgoing HTTP request (`method`, `origin`, `path`, `query`, optional `body_sha256`,
 * `iat`, `jti`, and `chain_digest`) to the leaf mandate's `cnf.jwk` key via a compact ES256 JWS.
 */

import type { MandateRootRequest } from "../claims/index.js";
import type { VerifyHttpErrorCode } from "../errors/index.js";
import type {
  EffectiveLeafTerms,
  MandateOfflineLinkPayload,
  RootKeyPolicy,
  VerifyCheck,
} from "../offline/index.js";
import type { MandateNarrowsCtx } from "../scope/index.js";

export const MANDATE_PROOF_HEADER = "X-Mandate-Proof" as const;
export const MANDATE_POP_HEADER = "X-Mandate-Pop" as const;
export const MANDATE_POP_JWS_TYP = "mandate-pop+jws" as const;
export const MANDATE_POP_VERSION = 1 as const;

export const DEFAULT_MAX_POP_AGE_SECONDS = 60;
export const DEFAULT_MAX_CLOCK_SKEW_SECONDS = 30;
export const DEFAULT_MAX_PROOF_HEADER_BYTES = 32_768;
export const DEFAULT_MAX_POP_HEADER_BYTES = 4_096;

/** Canonical payload inside a compact ES256 `mandate-pop+jws` token. */
export interface MandateHttpPopPayload {
  readonly v: typeof MANDATE_POP_VERSION;
  readonly method: string;
  readonly origin: string;
  readonly path: string;
  readonly query: string;
  readonly body_sha256?: string;
  readonly iat: number;
  readonly jti: string;
  readonly chain_digest: string;
}

/**
 * Pluggable replay-protection store for HTTP PoP `jti` nonces.
 *
 * Returns `true` when `jti` was unseen and recorded until `expiresAt` (UNIX epoch seconds),
 * or `false` when `jti` was already consumed and has not expired.
 */
export interface ReplayStore {
  consume(jti: string, expiresAt: number, now?: number): boolean | Promise<boolean>;
}

export interface MemoryReplayStoreOptions {
  /** Maximum retained entries before evicting oldest keys (default: 10,000). */
  readonly maxEntries?: number;
  /** Optional clock source in UNIX epoch seconds (defaults to wall clock). */
  readonly now?: () => number;
}

export interface MemoryReplayStore extends ReplayStore {
  readonly size: number;
  clear(): void;
}

export type HttpHeadersInput =
  | Headers
  | Readonly<Record<string, string | ReadonlyArray<string> | undefined>>;

export type HttpBodyInput = string | Uint8Array | ArrayBuffer | null | undefined;

export interface HttpRequestLike {
  readonly method: string;
  readonly url: string;
  readonly headers?: HttpHeadersInput;
  readonly body?: HttpBodyInput;
}

export interface NormalizedHttpRequest {
  readonly method: string;
  readonly origin: string;
  readonly host: string;
  readonly path: string;
  readonly query: string;
}

export type HttpScopeMapperContext = NormalizedHttpRequest;
export type HttpScopeMapper = (ctx: HttpScopeMapperContext) => string | null;

export interface SignHttpRequestOptions {
  /** Override UNIX epoch seconds for `iat` (defaults to wall clock). */
  readonly iat?: number;
  /** Override unique per-request `jti` nonce (defaults to a fresh ULID). */
  readonly jti?: string;
  /** Explicit request body bytes/string to hash into `body_sha256`. */
  readonly body?: HttpBodyInput;
  /** Include `body_sha256` even when the body is empty (default: false). */
  readonly includeEmptyBodyHash?: boolean;
  /** Precomputed `chainDigest` of the proof bundle (computed automatically when omitted). */
  readonly chainDigest?: string;
  /** Encode `X-Mandate-Proof` as base64url canonical JSON (default: true). */
  readonly encodeProofHeader?: boolean;
}

export interface SignedHttpRequest {
  readonly pop: string;
  readonly proofHeader: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly payload: MandateHttpPopPayload;
  readonly chainDigest: string;
}

export interface VerifyHttpRequestOptions extends MandateNarrowsCtx, RootKeyPolicy {
  /** Expected WebAuthn relying-party ID for the root passkey assertion. */
  readonly expectedRpId?: string;
  /** Expected WebAuthn ceremony origin (`clientData.origin`) for the root assertion. */
  readonly expectedWebAuthnOrigin?: string;
  /** Expected HTTP request origin (e.g. `"https://api.example.com"`), guarding against Host spoofing. */
  readonly expectedRequestOrigin?: string;
  /** Current UNIX epoch seconds for expiry & PoP freshness checks (defaults to wall clock). */
  readonly now?: number;
  /** Maximum accepted age `now - pop.iat` in seconds (default: 60). */
  readonly maxPopAgeSeconds?: number;
  /** Maximum accepted future skew `pop.iat - now` in seconds (default: 30). */
  readonly maxClockSkewSeconds?: number;
  /** Maximum byte length of `X-Mandate-Proof` header (default: 32,768). */
  readonly maxProofHeaderBytes?: number;
  /** Maximum byte length of `X-Mandate-Pop` header (default: 4,096). */
  readonly maxPopHeaderBytes?: number;
  /** Optional replay store checked after cryptographic, freshness, and scope checks pass. */
  readonly replayStore?: ReplayStore;
  /** Custom HTTP request -> Mandate scope mapper (defaults to `mandate:http:request?methods=<METHOD>&target=url:<host><path>`). */
  readonly scopeMapper?: HttpScopeMapper;
  /** Explicit raw body override (if omitted on a Fetch `Request`, reads `request.clone().arrayBuffer()`). */
  readonly body?: HttpBodyInput;
  /** Require `body_sha256` to be signed even on bodyless requests (default: false). */
  readonly requireBodyHash?: boolean;
  /** Optional proof override instead of reading `X-Mandate-Proof`. */
  readonly proof?: unknown;
  /** Optional PoP JWS override instead of reading `X-Mandate-Pop`. */
  readonly pop?: string;
  /** Accept a 64-byte raw P1363 WebAuthn signature when it is not valid ASN.1 DER (default: false). */
  readonly allowRawP1363?: boolean;
}

export type VerifyHttpRequestResult =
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
      readonly requiredScope: string | null;
      readonly pop: MandateHttpPopPayload;
      readonly request: NormalizedHttpRequest;
    }
  | {
      readonly ok: false;
      readonly code: VerifyHttpErrorCode;
      readonly detail: string;
      readonly checks: ReadonlyArray<VerifyCheck>;
    };
