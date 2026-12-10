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
  readonly cards: Map<string, { id: string; status: string; spendLimitCents: number; balanceCents: number }>;
}

export function createMockCrossmintRail(options?: {
  readonly verifyUserJwt?: (jwt: string) => Promise<Record<string, unknown> | null>;
}): MockCrossmintRail;

export function createMockAgentCardRail(): MockAgentCardRail;
