/** Public TypeScript contracts for the AgentCard virtual-card payment adapter. */

import type {
  FetchLike,
  PaymentCredentialInput,
  PaymentCurrency,
  PaymentDecisionResult,
  PaymentGate,
  PaymentMandateGrant,
} from "./types.js";

export interface AgentCardSummary {
  readonly id: string;
  readonly cardholderId?: string;
  readonly last4?: string;
  readonly expiry?: string;
  readonly spendLimitCents: number;
  readonly balanceCents?: number;
  readonly status: "OPEN" | "CLOSED" | string;
  readonly createdAt?: string;
}

export interface AgentCardDetails extends AgentCardSummary {
  readonly pan: string;
  readonly cvv: string;
}

export interface AgentCardAdapterOptions {
  readonly gate: PaymentGate;
  readonly accessToken?: string;
  readonly getAccessToken?: () => Promise<string> | string;
  readonly baseUrl?: string;
  readonly allowInsecureHttp?: boolean;
  readonly defaultCurrency?: PaymentCurrency;
  readonly fetch?: FetchLike;
}

export interface AgentCardIssueInput {
  readonly credential: PaymentCredentialInput;
  readonly amountCents: number;
  readonly currency?: PaymentCurrency;
  readonly cardholderId?: string;
  readonly merchantRef?: string;
  readonly idempotencyKey?: string;
}

export interface AgentCardPaymentAdapter {
  readonly baseUrl: string;
  readonly issueCard: (
    input: AgentCardIssueInput,
  ) => Promise<PaymentDecisionResult<{
    readonly grant: PaymentMandateGrant;
    readonly card: AgentCardSummary;
    readonly redacted: unknown;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly getCard: (
    cardId: string,
  ) => Promise<PaymentDecisionResult<{
    readonly card: AgentCardSummary;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly getCardDetails: (
    cardId: string,
  ) => Promise<PaymentDecisionResult<{
    readonly details: AgentCardDetails;
    readonly redacted: unknown;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly closeCard: (
    cardId: string,
  ) => Promise<PaymentDecisionResult<{
    readonly cardId: string;
    readonly status: number;
  }>>;
}
