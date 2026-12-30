/**
 * Closed error code catalog and shared contracts for `@sibylline-labs/mandate-payments`.
 * Every code in `PAYMENT_ERROR_CODES` has a matching `### <code>` heading in `docs/ERRORS.md`.
 */

import type {
  AuthorityClientOptions,
  HttpRequestLike,
  MandateAuthorityClient,
  MandateJwks,
  MandateNodeClaims,
  MandateRefusalCode,
  MandateRegistry,
  MandateRefOracle,
  MandateStamp,
  MandateStampRefusal,
  MandateUseResult,
  ReplayStore,
  VerifyHttpErrorCode,
  VerifyOfflineProofOptions,
} from "@sibylline-labs/mandate";

export const PAYMENT_ERROR_CODES = [
  "cap_exceeded",
  "idempotency_conflict",
  "credential_already_issued",
  "rail_misconfigured",
  "rail_error",
  "intent_not_found",
  "card_not_found",
  "line_unverified",
] as const;

export type PaymentErrorCode = (typeof PAYMENT_ERROR_CODES)[number];

/** Decline codes only the JIT card authorizer returns. */
export const CARD_DECLINE_CODES = [
  "invalid_authorization_request",
  "unsupported_transaction",
  "root_key_not_enrolled",
  "currency_not_allowed",
  "merchant_not_allowed",
  "mcc_not_allowed",
  "hold_conflict",
  "hold_unavailable",
] as const;

export type PaymentDenialCode =
  | PaymentErrorCode
  | VerifyHttpErrorCode
  | MandateRefusalCode
  | MandateStampRefusal
  | "authority_error";

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export type PaymentRailKind = "crossmint" | "agentcard";

export const SUPPORTED_PAYMENT_CURRENCIES = ["CAD", "EUR", "GBP", "USD"] as const;
export type PaymentCurrency = (typeof SUPPORTED_PAYMENT_CURRENCIES)[number];

export type PaymentCredentialInput =
  | {
      readonly kind: "http_pop";
      readonly request: Request | HttpRequestLike;
      readonly proof?: unknown;
      readonly pop?: string;
      readonly body?: string | Uint8Array;
    }
  | {
      readonly kind: "offline";
      readonly proof: unknown;
    }
  | {
      readonly kind: "online";
      readonly handle: string;
      readonly session: string;
      /**
       * Claims of every node from the root to this mandate, root first, as the Authority returned
       * them when each was minted. Needed for a mandate more than one hop below its root, and for
       * any sub-agent when the Authority has no `readLeaf`. Checked against the grant.
       */
      readonly line?: ReadonlyArray<MandateNodeClaims>;
    };

export interface PaymentMandateGrant {
  readonly tier: "offline" | "http_pop" | "online";
  readonly rail: PaymentRailKind;
  readonly rootId: string;
  readonly chainDigest: string;
  readonly scope: string;
  readonly coveredBy: string;
  readonly amountCents: number;
  readonly currency: PaymentCurrency;
  readonly merchant?: string;
  readonly depth: number;
  readonly popJti?: string;
  readonly mandateId?: string;
  readonly useId?: string;
  readonly stamp?: MandateStamp;
}

export interface PaymentDenial {
  readonly ok: false;
  readonly code: PaymentDenialCode;
  readonly detail: string;
  readonly tamper: boolean;
  readonly upstreamStatus?: number;
  readonly upstreamCode?: string | null;
}

export type PaymentDecisionResult<T> =
  | ({ readonly ok: true } & T)
  | PaymentDenial;

export interface SpendHopBudget {
  readonly hopId: string;
  readonly scopeKey: string;
  readonly capCents: number;
}

export interface SpendHopUse {
  readonly hopId: string;
  readonly maxUses: number;
}

export interface ActiveRailResource {
  readonly rail: PaymentRailKind;
  readonly kind: "order_intent" | "checkout_run" | "virtual_card";
  readonly resourceId: string;
  readonly rootId: string;
  readonly chainDigest: string;
  readonly handlerKey?: string;
  readonly amountCents?: number;
  readonly currency?: PaymentCurrency;
}

export type SpendReservationResult =
  | { readonly ok: true; readonly reservationId: string }
  | { readonly ok: false; readonly hopId: string; readonly capCents: number; readonly spentCents: number };

export interface PaymentStateStore {
  readonly isRevoked: (rootId: string) => boolean;
  readonly markRevoked: (rootId: string) => void;
  readonly reserveSpend: (hops: ReadonlyArray<SpendHopBudget>, amountCents: number) => SpendReservationResult;
  readonly releaseSpend: (reservationId: string) => void;
  readonly incrementUse: (hopId: string, maxUses: number) => boolean;
  /** Count one use against every hop, or against none when any hop is exhausted. */
  readonly incrementUses: (hops: ReadonlyArray<SpendHopUse>) => boolean;
  readonly registerRootCap: (rootId: string, scopeKey: string, capCents: number) => void;
  readonly getRootCap: (rootId: string, scopeKey: string) => number | undefined;
  readonly getHopSpent: (hopId: string, scopeKey: string) => number;
  readonly registerResource: (resource: ActiveRailResource) => void;
  readonly listActiveResources: (rootId: string) => ReadonlyArray<ActiveRailResource>;
  readonly findResource: (resourceId: string) => ActiveRailResource | undefined;
  readonly markResourceClosed: (resourceId: string) => void;
}

export type IdempotencyStatus = "pending" | "issued" | "failed" | "uncertain";

export interface IdempotencyRecord {
  readonly key: string;
  readonly status: IdempotencyStatus;
  readonly rail: PaymentRailKind;
  readonly operation: string;
  readonly amountCents: number;
  readonly currency: PaymentCurrency;
  readonly rootId: string;
  readonly chainDigest: string;
  readonly resourceId?: string;
  readonly errorCode?: string;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export type IdempotencyClaimResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly existing: IdempotencyRecord };

export interface IdempotencyStore {
  readonly claimPending: (
    record: Omit<IdempotencyRecord, "status" | "createdAt" | "updatedAt">,
  ) => IdempotencyClaimResult;
  readonly markIssued: (key: string, resourceId?: string) => void;
  readonly markFailedPreIssuance: (key: string, errorCode: string) => void;
  readonly markUncertain: (key: string, errorCode: string) => void;
  readonly get: (key: string) => IdempotencyRecord | undefined;
}

export interface PaymentAuthorityLike {
  readonly use: MandateAuthorityClient["use"];
  /** Lets the gate refuse before a use is spent. `createAuthorityClient` provides it. */
  readonly readLeaf?: MandateAuthorityClient["readLeaf"];
  readonly revoke?: MandateAuthorityClient["revoke"];
  readonly jwks?: MandateAuthorityClient["jwks"];
}

export interface PaymentOnlineOptions {
  readonly authority?: PaymentAuthorityLike;
  readonly client?: AuthorityClientOptions;
  readonly verifyStamp?: {
    readonly enabled: boolean;
    readonly jwks?: MandateJwks;
    readonly expectedOrgId?: string;
    readonly expectedIssuer?: string;
  };
}

export interface PaymentGateOptions {
  readonly registry?: MandateRegistry;
  readonly refContains?: MandateRefOracle;
  readonly offline?: Omit<VerifyOfflineProofOptions, "requiredScope">;
  readonly expectedRequestOrigin?: string;
  readonly requirePop?: boolean;
  readonly replayStore?: ReplayStore;
  readonly maxPopAgeSeconds?: number;
  readonly maxClockSkewSeconds?: number;
  readonly online?: PaymentOnlineOptions;
  readonly stateStore?: PaymentStateStore;
  readonly idempotencyStore?: IdempotencyStore;
  readonly now?: () => number;
}

export interface PaymentAuthorizeInput {
  readonly rail: PaymentRailKind;
  readonly operation: string;
  readonly amountCents: number;
  readonly currency: PaymentCurrency;
  readonly merchant?: string;
  readonly credential: PaymentCredentialInput;
  readonly reserveSpend: boolean;
  readonly idempotencyKey?: string;
  readonly idempotencyNamespace?: string;
}

export interface PaymentAuthorization {
  readonly ok: true;
  readonly grant: PaymentMandateGrant;
  readonly reservationId: string | null;
  readonly scopedIdempotencyKey: string | null;
}

export type PaymentAuthorizeResult = PaymentAuthorization | PaymentDenial;

export type RailResourceCancelHandler = (
  resource: ActiveRailResource,
) => Promise<{ readonly ok: boolean; readonly status?: number; readonly detail?: string }>;

export interface CascadeResourceOutcome {
  readonly rail: PaymentRailKind;
  readonly kind: ActiveRailResource["kind"];
  readonly resourceId: string;
  readonly ok: boolean;
  readonly status?: number;
  readonly detail?: string;
}

export interface CascadeRevokeResult {
  readonly rootId: string;
  readonly authorityRevoked: ReadonlyArray<string>;
  readonly resources: ReadonlyArray<CascadeResourceOutcome>;
}

export interface PaymentGate {
  readonly registry: MandateRegistry;
  readonly stateStore: PaymentStateStore;
  readonly idempotencyStore: IdempotencyStore;
  readonly authorize: (input: PaymentAuthorizeInput) => Promise<PaymentAuthorizeResult>;
  readonly releaseReservation: (reservationId: string | null) => void;
  readonly registerCancelHandler: (rail: PaymentRailKind, handler: RailResourceCancelHandler) => string;
  readonly registerRootCap: (rootId: string, scope: string, capCents?: number) => void;
  readonly revokeRoot: (
    rootId: string,
    options?: {
      readonly mandateId?: string;
      readonly holder?: { readonly handle: string; readonly session: string };
    },
  ) => Promise<CascadeRevokeResult>;
}
