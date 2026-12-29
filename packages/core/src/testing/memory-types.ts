/**
 * Types and internal store shape for `createMemoryAuthority()`.
 */

import type {
  MandateClaimResult,
  MandateJwks,
  MandateMemberPrincipal,
  MandateMintCaller,
  MandateMintChildRequest,
  MandateMintResult,
  MandateNarrowsCtx,
  MandateNodeClaims,
  MandateRefusal,
  MandateRefusalCode,
  MandateRequestCreate,
  MandateRequestCreated,
  MandateRequestSignResult,
  MandateRequestStatus,
  MandateRequestTerms,
  MandateRequestView,
  MandateUseRequest,
  MandateUseResult,
  MandateWakeRecord,
  P256PublicJwk,
  SpendLedgerResult,
  SpendLedgerStore,
  SpendLedger,
  WebAuthnAssertion,
} from "../core/index.js";

export interface MemoryAuthorityOptions extends MandateNarrowsCtx {
  /** Org ULID (`org_<ULID>` or bare 26-char ULID). Defaults to a deterministic test ULID. */
  readonly orgId?: string;
  /** Issuer `https://` origin embedded as `iss` in `mandate-use+jws`. */
  readonly issuer?: string;
  /** Base `https://` URL for generated `sign_url` links. */
  readonly signUrlBase?: string;
  /** Optional relying-party ID/origin enforced when verifying enrolled passkeys. */
  readonly rpId?: string;
  readonly origin?: string;
  /** Epoch-seconds clock (defaults to wall clock). */
  readonly now?: () => number;
  /** Custom assertion verifier; when omitted, verifies against enrolled passkeys (or accepts well-formed challenge match if none enrolled). */
  readonly verifyAssertion?: (assertion: WebAuthnAssertion, challenge: string) => boolean | Promise<boolean>;
  /** Where spend holds live (defaults to a fresh in-memory store). */
  readonly spendStore?: SpendLedgerStore;
  /** Called after a request is signed or a node is revoked. Its failure never undoes the change. */
  readonly onEvent?: (record: MandateWakeRecord) => void | Promise<void>;
}

export interface MemorySpendReserveRequest {
  readonly handle: string;
  readonly session: string;
  /** A capped scope whose own `max` is the amount to hold. */
  readonly scope: string;
  readonly idempotency_key: string;
  readonly ttl_seconds?: number;
}

export interface MemorySpendHoldRequest {
  readonly handle: string;
  readonly session: string;
  readonly hold_id: string;
}

export type MemorySpendResult = SpendLedgerResult | MandateRefusal;

/** Spend holds bound to a presented handle and its holder session. */
export interface MemorySpendDoors {
  readonly reserveSpend: (input: MemorySpendReserveRequest) => Promise<MemorySpendResult>;
  readonly captureSpend: (input: MemorySpendHoldRequest & { readonly amount?: number }) => Promise<MemorySpendResult>;
  readonly releaseSpend: (input: MemorySpendHoldRequest) => Promise<MemorySpendResult>;
}

export interface MemoryAuthorityNode {
  readonly claims: MandateNodeClaims;
  readonly digest: string;
  readonly uses_spent: number;
  readonly revoked: boolean;
}

export interface MemoryAuthority extends MemorySpendDoors {
  readonly spend: Pick<SpendLedger, "balance" | "getHold" | "expire" | "nextExpiry">;
  readonly orgId: string;
  readonly issuer: string;
  readonly registerPasskey: (credentialId: string, publicKeyJwk: P256PublicJwk) => void;
  readonly mintRoot: (input: unknown) => Promise<MandateMintResult>;
  readonly mintChild: (input: MandateMintChildRequest, caller: MandateMintCaller) => Promise<MandateMintResult>;
  readonly use: (input: MandateUseRequest) => Promise<MandateUseResult>;
  readonly revoke: (mandateId: string) => Promise<{ readonly revoked: ReadonlyArray<string> }>;
  readonly createRequest: (input: MandateRequestCreate) => Promise<MandateRequestCreated>;
  readonly listRequests: () => ReadonlyArray<MandateRequestView>;
  readonly signRequest: (requestId: string, signer: MandateMemberPrincipal, assertion: WebAuthnAssertion) => Promise<MandateRequestSignResult>;
  readonly claimRequest: (requestId: string, claimToken: string) => Promise<MandateClaimResult>;
  readonly node: (mandateId: string) => MemoryAuthorityNode | undefined;
  readonly jwks: () => Promise<MandateJwks>;
}

export interface StoredNode {
  readonly claims: Omit<MandateNodeClaims, "holder_session">;
  readonly digest: string;
  holder: string | null;
  usesSpent: number;
  revoked: boolean;
  readonly children: Array<string>;
}

export interface StoredRequest {
  readonly request_id: string;
  readonly claimTokenHash: string;
  readonly terms: MandateRequestTerms;
  readonly iat: number;
  readonly expires_at: number;
  status: MandateRequestStatus;
  mandateId: string | null;
}

export interface MemoryStoreCtx {
  readonly orgUlid: string;
  readonly signUrlBase: string;
  readonly now: () => number;
  readonly newId: () => string;
  readonly nodes: Map<string, StoredNode>;
  readonly byHash: Map<string, string>;
  readonly requests: Map<string, StoredRequest>;
  readonly isRevoked: (id: string) => boolean;
  readonly verifyPasskey: (assertion: WebAuthnAssertion, challenge: string) => Promise<boolean>;
  readonly hasInvalidScopeOrDirectRootViolation: (scopes: ReadonlyArray<string>, maxDepth: number, isChild: boolean) => boolean;
  readonly emit: (build: () => MandateWakeRecord) => void;
}

export interface MemorySpendCtx {
  readonly ledger: SpendLedger;
  readonly narrowsCtx: MandateNarrowsCtx;
  readonly now: () => number;
  readonly present: (handle: unknown) => Promise<string | null>;
  readonly nodeOf: (handleHash: string | null, session: string) => StoredNode | MandateRefusalCode;
  readonly admit: (handleHash: string | null, session: string, at: number) => StoredNode | MandateRefusalCode;
  readonly lineOf: (leaf: StoredNode) => ReadonlyArray<StoredNode>;
  readonly remainingOn: (line: ReadonlyArray<StoredNode>) => number;
}
