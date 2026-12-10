import type { FetchLike } from "@sibylline-labs/mandate-payments";

export interface MockRailCall {
  readonly method: string;
  readonly path: string;
  readonly headers: Record<string, string>;
  readonly body: unknown;
}

export interface MockCrossmintRail {
  readonly fetch: FetchLike;
  readonly calls: Array<MockRailCall>;
  readonly intents: Map<string, { status: string; spentCents: number; totalCents: number }>;
  readonly checkouts: Map<string, { runId: string; status: string }>;
}

export interface MockAgentCardRail {
  readonly fetch: FetchLike;
  readonly calls: Array<MockRailCall>;
  readonly cards: Map<
    string,
    {
      id: string;
      status: string;
      spend_limit_cents: number;
      balance_cents: number;
      user_id: string;
    }
  >;
  readonly wallet: {
    balance_cents: number;
    committed_cents: number;
    available_cents: number;
  };
}

export function createMockCrossmintRail(options?: {
  readonly verifyUserJwt?: (jwt: string) => Promise<Record<string, unknown> | null>;
}): MockCrossmintRail;

export function createMockAgentCardRail(options?: {
  readonly tokenTtlSeconds?: number;
  readonly rejectSecret?: string;
  readonly asyncFundingKeys?: ReadonlyArray<string>;
  readonly inFlightKeys?: ReadonlyArray<string>;
  readonly initialWalletCents?: number;
}): MockAgentCardRail;
