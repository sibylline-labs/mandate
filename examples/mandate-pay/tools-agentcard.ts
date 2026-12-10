import { mutation, number, object, query, string } from "apps";
import type { MandatePayMutationContext, MandatePayQueryContext } from "./accounts.js";
import { logAuditDecision, resolveRuntimeConfig } from "./config.js";
import { asJson, createAgentCardAdapterForAccount } from "./rail-helpers.js";
import { AgentCardResult } from "./schema.js";
import { createSqlitePaymentGate } from "./sqlite-store.js";

export const agentcardInfo = query(
  {
    description: "Read AgentCard v2 API mode and organization info (`GET /api/v2`).",
    input: object({}),
    output: AgentCardResult,
  },
  async (ctx: MandatePayQueryContext) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const ac = ctx.app.accounts.agentcard[0];
    if (!ac) {
      return { ok: false, code: "rail_misconfigured", detail: "AgentCard account is not linked.", upstreamCalls: 0 };
    }
    const adapter = createAgentCardAdapterForAccount(ac, createSqlitePaymentGate(ctx.sql as never, cfg), ctx.fetch);
    const res = await adapter.getApiInfo();
    return res.ok
      ? { ok: true, upstreamCalls: 1, data: asJson(res.info) }
      : { ok: false, code: res.code, detail: res.detail, upstreamCalls: 1 };
  },
);

export const agentcardWallet = query(
  {
    description: "Read AgentCard v2 company wallet balance (`GET /api/v2/company_wallet`).",
    input: object({}),
    output: AgentCardResult,
  },
  async (ctx: MandatePayQueryContext) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const ac = ctx.app.accounts.agentcard[0];
    if (!ac) {
      return { ok: false, code: "rail_misconfigured", detail: "AgentCard account is not linked.", upstreamCalls: 0 };
    }
    const adapter = createAgentCardAdapterForAccount(ac, createSqlitePaymentGate(ctx.sql as never, cfg), ctx.fetch);
    const res = await adapter.getCompanyWallet();
    return res.ok
      ? { ok: true, upstreamCalls: 1, data: asJson(res.wallet) }
      : { ok: false, code: res.code, detail: res.detail, upstreamCalls: 1 };
  },
);

export const agentcardListCards = query(
  {
    description: "List issued AgentCard v2 virtual cards (`GET /api/v2/cards`).",
    input: object({ userId: string().optional(), limit: number().default(20) }),
    output: AgentCardResult,
  },
  async (ctx: MandatePayQueryContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const ac = ctx.app.accounts.agentcard[0];
    if (!ac) {
      return { ok: false, code: "rail_misconfigured", detail: "AgentCard account is not linked.", upstreamCalls: 0 };
    }
    const adapter = createAgentCardAdapterForAccount(ac, createSqlitePaymentGate(ctx.sql as never, cfg), ctx.fetch);
    const res = await adapter.listCards({
      limit: input.limit,
      ...(input.userId ? { userId: input.userId } : {}),
    });
    return res.ok
      ? { ok: true, upstreamCalls: 1, data: asJson({ cards: res.cards, hasMore: res.hasMore, cursor: res.cursor }) }
      : { ok: false, code: res.code, detail: res.detail, upstreamCalls: 1 };
  },
);

export const agentcardCollectPendingCard = mutation(
  {
    description: "Collect an AgentCard v2 virtual card after 202 funding_in_progress using its Idempotency-Key.",
    input: object({ idempotencyKey: string({ minLength: 1 }) }),
    output: AgentCardResult,
  },
  async (ctx: MandatePayMutationContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const ac = ctx.app.accounts.agentcard[0];
    if (!ac) {
      return { ok: false, code: "rail_misconfigured", detail: "AgentCard account is not linked.", upstreamCalls: 0 };
    }
    const gate = createSqlitePaymentGate(ctx.sql, cfg);
    const adapter = createAgentCardAdapterForAccount(ac, gate, ctx.fetch);
    const res = await adapter.collectPendingCard(input.idempotencyKey);
    if (!res.ok) {
      return { ok: false, code: res.code, detail: res.detail, upstreamCalls: 1 };
    }
    return {
      ok: true,
      upstreamCalls: 1,
      data: asJson(res.pending ? { pending: true, funding: res.funding } : { pending: false, card: res.card }),
    };
  },
);

export const agentcardCloseCard = mutation(
  {
    description: "Close an AgentCard v2 virtual card (`POST /api/v2/cards/:id/close`).",
    input: object({ cardId: string({ minLength: 1 }) }),
    output: AgentCardResult,
  },
  async (ctx: MandatePayMutationContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const ac = ctx.app.accounts.agentcard[0];
    if (!ac) {
      return { ok: false, code: "rail_misconfigured", detail: "AgentCard account is not linked.", upstreamCalls: 0 };
    }
    const gate = createSqlitePaymentGate(ctx.sql, cfg);
    const adapter = createAgentCardAdapterForAccount(ac, gate, ctx.fetch);
    const res = await adapter.closeCard(input.cardId);
    if (!res.ok) {
      return { ok: false, code: res.code, detail: res.detail, upstreamCalls: 1 };
    }
    ctx.sql.exec(
      "UPDATE checkout_runs SET status = 'closed', updated_at = ? WHERE card_id = ?",
      Math.floor(Date.now() / 1000),
      input.cardId,
    );
    logAuditDecision(ctx.sql, {
      toolName: "agentcard.closeCard",
      scope: `agentcard:card:${input.cardId}`,
      outcome: "revoked",
      code: "card_closed",
      reason: `Closed AgentCard virtual card ${input.cardId}`,
      upstreamCalls: 1,
    });
    return { ok: true, upstreamCalls: 1, data: asJson(res) };
  },
);

export const agentcardTestFund = mutation(
  {
    description: "Sandbox helper: fund the AgentCard company wallet (`POST /api/v2/company_wallet/test_fund`).",
    input: object({ amountCents: number() }),
    output: AgentCardResult,
  },
  async (ctx: MandatePayMutationContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const ac = ctx.app.accounts.agentcard[0];
    if (!ac) {
      return { ok: false, code: "rail_misconfigured", detail: "AgentCard account is not linked.", upstreamCalls: 0 };
    }
    const adapter = createAgentCardAdapterForAccount(ac, createSqlitePaymentGate(ctx.sql, cfg), ctx.fetch);
    const res = await adapter.testFundCompanyWallet({ amountCents: Math.round(input.amountCents) });
    return res.ok
      ? { ok: true, upstreamCalls: 1, data: asJson(res.wallet) }
      : { ok: false, code: res.code, detail: res.detail, upstreamCalls: 1 };
  },
);

export const agentcardTestCharge = mutation(
  {
    description: "Sandbox helper: simulate a merchant charge on an AgentCard virtual card (`POST /api/v2/cards/:id/test_charge`).",
    input: object({
      cardId: string({ minLength: 1 }),
      amountCents: number().optional(),
      merchant: string().optional(),
      mcc: string().optional(),
    }),
    output: AgentCardResult,
  },
  async (ctx: MandatePayMutationContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const ac = ctx.app.accounts.agentcard[0];
    if (!ac) {
      return { ok: false, code: "rail_misconfigured", detail: "AgentCard account is not linked.", upstreamCalls: 0 };
    }
    const adapter = createAgentCardAdapterForAccount(ac, createSqlitePaymentGate(ctx.sql, cfg), ctx.fetch);
    const res = await adapter.testChargeCard(input.cardId, {
      ...(input.amountCents !== undefined ? { amountCents: Math.round(input.amountCents) } : {}),
      ...(input.merchant ? { merchant: input.merchant } : {}),
      ...(input.mcc ? { mcc: input.mcc } : {}),
    });
    return res.ok
      ? { ok: true, upstreamCalls: 1, data: asJson(res.transaction) }
      : { ok: false, code: res.code, detail: res.detail, upstreamCalls: 1 };
  },
);
