/** Public TypeScript contracts for the AgentCard v2 virtual-card payment adapter. */

import type {
  FetchLike,
  PaymentCredentialInput,
  PaymentCurrency,
  PaymentDecisionResult,
  PaymentGate,
  PaymentMandateGrant,
} from "./types.js";

export type AgentCardStatus =
  | "creating"
  | "pending_approval"
  | "open"
  | "in_use"
  | "paused"
  | "pausing"
  | "closing"
  | "closed"
  | string;

export type AgentCardType = "single_use" | "multi_use";
export type AgentCardScopePreset = "ai_labs";
export type AgentCardSpendingLimitInterval = "daily" | "weekly" | "monthly" | "yearly";

export interface AgentCardSpendingLimit {
  readonly interval: AgentCardSpendingLimitInterval;
  readonly amountCents: number;
}

export interface AgentCardSpendingControlsInput {
  readonly perAuthorizationCents?: number | null;
  readonly limits?: ReadonlyArray<AgentCardSpendingLimit> | null;
  readonly allowedMccs?: ReadonlyArray<string> | null;
  readonly blockedMccs?: ReadonlyArray<string> | null;
}

export interface AgentCardSpendingControls {
  readonly perAuthorizationCents: number | null;
  readonly limits: ReadonlyArray<AgentCardSpendingLimit>;
  readonly allowedMccs: ReadonlyArray<string> | null;
  readonly blockedMccs: ReadonlyArray<string> | null;
}

export interface AgentCardApiInfo {
  readonly object: "api_v2";
  readonly organizationId: string;
  readonly testMode: boolean;
  readonly mode?: "sandbox" | "production" | string;
}

export interface AgentCardSummary {
  readonly object: "card";
  readonly id: string;
  readonly status: AgentCardStatus;
  readonly type: AgentCardType | string;
  readonly spendLimitCents: number;
  readonly balanceCents: number;
  readonly spendingControls?: AgentCardSpendingControls;
  readonly last4: string;
  readonly expiry: string;
  readonly userId?: string | null;
  readonly cardholderName?: string;
  readonly billingAddress?: string;
  readonly fundsSource?: string;
  readonly transferId?: string;
  readonly closedReason?: string;
  readonly cardExpiresAt?: string;
  readonly createdAt: string;
}

export interface AgentCardFunding {
  readonly object: "card_funding";
  readonly status: "funding_in_progress";
  readonly transferId?: string;
  readonly retryAfterSeconds: number;
  readonly message?: string;
}

export interface AgentCardCredentials {
  readonly object: "card_credentials";
  readonly id: string;
  readonly number: string;
  readonly expMonth: string;
  readonly expYear: string;
  readonly cvc: string;
  readonly last4: string;
  readonly expiry: string;
  readonly cardholderName?: string;
  readonly billingAddress?: string;
}

/** Normalized credential details returned by `getCardDetails()` (clean DX alias for `getCardCredentials()`). */
export interface AgentCardDetails extends AgentCardCredentials {
  readonly pan: string;
  readonly cvv: string;
}

export interface AgentCardCompanyWallet {
  readonly object: "company_wallet";
  readonly livemode: boolean;
  readonly balanceCents: number;
  readonly committedCents: number;
  readonly availableCents: number;
  readonly flowOfFunds?: "user" | "company" | string;
  readonly defaultFundsSource?: string;
}

export interface AgentCardTestFundInput {
  readonly amountCents: number;
}

export interface AgentCardTestChargeInput {
  readonly amountCents?: number;
  readonly merchant?: string;
  readonly mcc?: string;
}

export interface AgentCardTestTransaction {
  readonly object: "test_transaction";
  readonly id: string;
  readonly cardId: string;
  readonly amountCents: number;
  readonly merchant: string;
  readonly mcc?: string;
  readonly status: "authorized" | "cleared" | "declined" | "voided" | "refunded" | string;
  readonly declineReason?: string;
  readonly originalTransactionId?: string;
  readonly simulated: boolean;
  readonly events: ReadonlyArray<string>;
  readonly card: AgentCardSummary;
}

export interface AgentCardOAuthProviderOptions {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly baseUrl?: string;
  readonly allowInsecureHttp?: boolean;
  readonly fetch?: FetchLike;
  readonly now?: () => number;
  readonly refreshSkewSeconds?: number;
}

export interface AgentCardOAuthProvider {
  readonly baseUrl: string;
  readonly getAccessToken: () => Promise<string>;
  readonly clearCache: () => void;
}

export interface AgentCardAdapterOptions {
  readonly gate: PaymentGate;
  readonly accessToken?: string;
  readonly getAccessToken?: () => Promise<string> | string;
  readonly clientId?: string;
  readonly clientSecret?: string;
  readonly defaultUserId?: string;
  readonly baseUrl?: string;
  readonly allowInsecureHttp?: boolean;
  readonly defaultCurrency?: PaymentCurrency;
  readonly fetch?: FetchLike;
  readonly now?: () => number;
  readonly oauthRefreshSkewSeconds?: number;
}

export interface AgentCardIssueInput {
  readonly credential: PaymentCredentialInput;
  readonly amountCents: number;
  readonly currency?: PaymentCurrency;
  readonly userId?: string;
  /** Legacy alias for `userId`. Mapped to `user_id` on `POST /api/v2/cards`. */
  readonly cardholderId?: string;
  readonly type?: AgentCardType;
  readonly expiresAt?: string;
  readonly scopePreset?: AgentCardScopePreset;
  readonly spendingControls?: AgentCardSpendingControlsInput;
  readonly merchantRef?: string;
  readonly idempotencyKey?: string;
}

export type AgentCardIssueOutcome =
  | {
      readonly pending: false;
      readonly grant: PaymentMandateGrant;
      readonly card: AgentCardSummary;
      readonly redacted: unknown;
      readonly headers: Readonly<Record<string, string>>;
    }
  | {
      readonly pending: true;
      readonly grant: PaymentMandateGrant;
      readonly funding: AgentCardFunding;
      readonly redacted: unknown;
      readonly headers: Readonly<Record<string, string>>;
    };

export interface AgentCardListInput {
  readonly limit?: number;
  readonly cursor?: string;
  readonly userId?: string;
  readonly status?: AgentCardStatus;
}

export interface AgentCardPaymentAdapter {
  readonly baseUrl: string;
  readonly getApiInfo: () => Promise<PaymentDecisionResult<{
    readonly info: AgentCardApiInfo;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly issueCard: (input: AgentCardIssueInput) => Promise<PaymentDecisionResult<AgentCardIssueOutcome>>;
  readonly collectPendingCard: (idempotencyKey: string) => Promise<PaymentDecisionResult<AgentCardIssueOutcome>>;
  readonly getCard: (cardId: string) => Promise<PaymentDecisionResult<{
    readonly card: AgentCardSummary;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly listCards: (input?: AgentCardListInput) => Promise<PaymentDecisionResult<{
    readonly cards: ReadonlyArray<AgentCardSummary>;
    readonly cursor: string | null;
    readonly hasMore: boolean;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly getCardCredentials: (cardId: string) => Promise<PaymentDecisionResult<{
    readonly credentials: AgentCardCredentials;
    readonly redacted: unknown;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly getCardDetails: (cardId: string) => Promise<PaymentDecisionResult<{
    readonly details: AgentCardDetails;
    readonly redacted: unknown;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly closeCard: (cardId: string) => Promise<PaymentDecisionResult<{
    readonly cardId: string;
    readonly status: number;
    readonly card?: AgentCardSummary;
  }>>;
  readonly getCompanyWallet: () => Promise<PaymentDecisionResult<{
    readonly wallet: AgentCardCompanyWallet;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly testFundCompanyWallet: (input: AgentCardTestFundInput) => Promise<PaymentDecisionResult<{
    readonly wallet: AgentCardCompanyWallet;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly testChargeCard: (
    cardId: string,
    input?: AgentCardTestChargeInput,
  ) => Promise<PaymentDecisionResult<{
    readonly transaction: AgentCardTestTransaction;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
}
