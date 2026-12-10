/**
 * Public TypeScript contracts for the Crossmint Agent Cards & Agent Checkouts adapter.
 *
 * Mirrors Crossmint's `/api/unstable` agentic-commerce schemas while keeping
 * untrusted upstream responses typed as `unknown` prior to validation.
 */

import type { Rs256AuthContext } from "./rs256.js";
import type {
  FetchLike,
  PaymentCredentialInput,
  PaymentCurrency,
  PaymentDecisionResult,
  PaymentGate,
  PaymentMandateGrant,
} from "./types.js";

export type CrossmintEnvironment = "staging" | "production";
export type CrossmintRailProvider = "vic" | "agentpay";
export type CrossmintCredentialFormat = "card" | "network-token";

export interface CrossmintMerchant {
  readonly name: string;
  readonly url: string;
  readonly countryCode: string;
}

export interface CrossmintOrderIntentRail {
  readonly rail: string;
  readonly provider?: string;
  readonly status: string;
  readonly credentialFormats?: ReadonlyArray<string>;
  readonly error?: { readonly code: string } | null;
}

export interface CrossmintOrderIntent {
  readonly orderIntentId: string;
  readonly paymentMethodId: string;
  readonly status: "active" | "cancelled" | "expired" | string;
  readonly amount: {
    readonly total: string;
    readonly spent: string;
    readonly reserved: string;
    readonly available: string;
    readonly currency: string;
  };
  readonly description: string;
  readonly merchant?: CrossmintMerchant;
  readonly rails: ReadonlyArray<CrossmintOrderIntentRail>;
  readonly expiresAt: string;
  readonly verificationConfig?: {
    readonly environment: "production" | "test";
    readonly publicApiKey: string;
    readonly allowanceId: string;
  };
}

export interface CrossmintMintedCredential {
  readonly id?: string;
  readonly credential: unknown;
  readonly raw: unknown;
}

export interface CrossmintPaymentMethod {
  readonly paymentMethodId: string;
  readonly type?: string;
  readonly status?: string;
  readonly brand?: string;
  readonly last4?: string;
  readonly raw: unknown;
}

export interface CrossmintCheckoutMessagePart {
  readonly type: string;
  readonly text?: string;
  readonly status?: string;
  readonly summary?: string;
  readonly outcome?: string;
  readonly question?: string;
}

export interface CrossmintCheckoutMessage {
  readonly id: string;
  readonly role: string;
  readonly revision?: number;
  readonly parts: ReadonlyArray<CrossmintCheckoutMessagePart>;
}

export interface CrossmintCheckoutRun {
  readonly runId: string;
  readonly status: string;
  readonly revision?: number;
  readonly requiredAction?: unknown;
  readonly browser?: { readonly embedUrl?: string } | null;
  readonly result?: unknown;
  readonly reason?: string;
}

export interface CrossmintAdapterOptions {
  readonly gate: PaymentGate;
  readonly apiKey: string;
  readonly environment?: CrossmintEnvironment;
  readonly baseUrl?: string;
  readonly allowInsecureHttp?: boolean;
  readonly origin?: string;
  readonly getUserJwt: (ctx?: Rs256AuthContext) => Promise<string> | string;
  readonly serverApiKey?: string;
  readonly userId?: string;
  readonly defaultIntentTtlSeconds?: number;
  readonly fetch?: FetchLike;
  readonly now?: () => number;
}

export interface CrossmintCreateOrderIntentInput {
  readonly credential: PaymentCredentialInput;
  readonly paymentMethodId: string;
  readonly amountCents: number;
  readonly currency: PaymentCurrency;
  readonly merchant?: CrossmintMerchant;
  readonly merchantRef?: string;
  readonly summary?: string;
  readonly expiresAt?: string;
}

export interface CrossmintMintCredentialInput {
  readonly credential: PaymentCredentialInput;
  readonly orderIntentId: string;
  readonly amountCents: number;
  readonly currency: PaymentCurrency;
  readonly idempotencyKey: string;
  readonly rail?: "agentic-token" | "spt" | "encrypted-card";
  readonly provider?: CrossmintRailProvider | "stripe";
  readonly format?: CrossmintCredentialFormat;
  readonly merchantRef?: string;
}

export interface CrossmintStartCheckoutInput {
  readonly credential: PaymentCredentialInput;
  readonly startUrl: string;
  readonly task: string;
  readonly maxCostCents: number;
  readonly currency: PaymentCurrency;
  readonly merchantRef?: string;
  readonly browserCountryCode?: string;
  readonly idempotencyKey?: string;
}

export interface CrossmintSubmitFormInput {
  readonly runId: string;
  readonly requestId: string;
  readonly answers: Readonly<Record<string, unknown>>;
  readonly messageId?: string;
}

export interface CrossmintSubmitPaymentInput {
  readonly runId: string;
  readonly requestId: string;
  readonly orderIntentId: string;
  readonly messageId?: string;
}

export interface CrossmintPaymentAdapter {
  readonly baseUrl: string;
  readonly environment: CrossmintEnvironment;
  readonly listPaymentMethods: () => Promise<PaymentDecisionResult<{
    readonly paymentMethods: ReadonlyArray<CrossmintPaymentMethod>;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly createOrderIntent: (
    input: CrossmintCreateOrderIntentInput,
  ) => Promise<PaymentDecisionResult<{
    readonly grant: PaymentMandateGrant;
    readonly intent: CrossmintOrderIntent;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly getOrderIntent: (
    orderIntentId: string,
  ) => Promise<PaymentDecisionResult<{
    readonly intent: CrossmintOrderIntent;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly mintCredential: (
    input: CrossmintMintCredentialInput,
  ) => Promise<PaymentDecisionResult<{
    readonly grant: PaymentMandateGrant;
    readonly minted: CrossmintMintedCredential;
    readonly redacted: unknown;
    readonly idempotencyKey: string;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly revokeOrderIntent: (
    orderIntentId: string,
  ) => Promise<PaymentDecisionResult<{
    readonly orderIntentId: string;
    readonly status: number;
  }>>;
  readonly startCheckoutRun: (
    input: CrossmintStartCheckoutInput,
  ) => Promise<PaymentDecisionResult<{
    readonly grant: PaymentMandateGrant;
    readonly run: CrossmintCheckoutRun;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly getCheckoutRun: (
    runId: string,
  ) => Promise<PaymentDecisionResult<{
    readonly run: CrossmintCheckoutRun;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly getCheckoutMessages: (
    runId: string,
    limit?: number,
  ) => Promise<PaymentDecisionResult<{
    readonly messages: ReadonlyArray<CrossmintCheckoutMessage>;
    readonly headers: Readonly<Record<string, string>>;
  }>>;
  readonly submitCheckoutForm: (
    input: CrossmintSubmitFormInput,
  ) => Promise<PaymentDecisionResult<{
    readonly runId: string;
    readonly requestId: string;
    readonly status: number;
    readonly data: unknown;
  }>>;
  readonly submitCheckoutPayment: (
    input: CrossmintSubmitPaymentInput,
  ) => Promise<PaymentDecisionResult<{
    readonly runId: string;
    readonly orderIntentId: string;
    readonly status: number;
    readonly data: unknown;
  }>>;
  readonly cancelCheckoutRun: (
    runId: string,
  ) => Promise<PaymentDecisionResult<{
    readonly runId: string;
    readonly status: number;
  }>>;
}
