import { json, mutation, object, query, record, string } from "apps";
import type { MandatePayMutationContext, MandatePayQueryContext } from "./accounts.js";
import { logAuditDecision, resolveRuntimeConfig } from "./config.js";
import { asJson, checkPmPendingCvc, createCrossmintAdapterForAccount } from "./rail-helpers.js";
import { CheckoutActionResult, CrossmintCardsResult } from "./schema.js";
import { createSqlitePaymentGate } from "./sqlite-store.js";

export const crossmintListCards = query(
  {
    description: "List saved Crossmint payment methods (brand, last4, rail status; never PAN/CVC) for the active buyer.",
    input: object({ buyerId: string().optional() }),
    output: CrossmintCardsResult,
  },
  async (ctx: MandatePayQueryContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const buyerId = input.buyerId?.trim() || cfg.activeBuyerId;
    const cm = ctx.app.accounts.crossmint[0];
    if (!cm) {
      return {
        ok: false,
        buyerId,
        code: "rail_misconfigured",
        detail: "Crossmint account is not linked in Executor Accounts.",
        paymentMethods: [],
      };
    }
    const { adapter } = createCrossmintAdapterForAccount(
      cm,
      createSqlitePaymentGate(ctx.sql as never, cfg),
      buyerId,
      ctx.fetch,
      cfg.displayOrigin,
    );
    const res = await adapter.listPaymentMethods();
    if (!res.ok) {
      return {
        ok: false,
        buyerId,
        code: res.code,
        detail: res.detail,
        paymentMethods: [],
      };
    }
    return {
      ok: true,
      buyerId,
      paymentMethods: res.paymentMethods.map((pm) => ({
        paymentMethodId: pm.paymentMethodId,
        ...(pm.type ? { type: pm.type } : {}),
        ...(pm.status ? { status: pm.status } : {}),
        ...(pm.brand ? { brand: pm.brand } : {}),
        ...(pm.last4 ? { last4: pm.last4 } : {}),
        pendingCvcRecollection: checkPmPendingCvc(pm.raw),
        raw: asJson(pm.raw),
      })),
    };
  },
);

export const crossmintCheckoutPoll = mutation(
  {
    description: "Poll a Crossmint Agent Checkout run and its latest agent messages.",
    input: object({
      runId: string({ minLength: 2 }),
      buyerId: string().optional(),
    }),
    output: CheckoutActionResult,
  },
  async (ctx: MandatePayMutationContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const buyerId = input.buyerId?.trim() || cfg.activeBuyerId;
    const cm = ctx.app.accounts.crossmint[0];
    if (!cm) {
      return {
        ok: false,
        code: "rail_misconfigured",
        detail: "Crossmint account is not linked.",
        upstreamCalls: 0,
      };
    }

    const gate = createSqlitePaymentGate(ctx.sql, cfg);
    const { adapter } = createCrossmintAdapterForAccount(cm, gate, buyerId, ctx.fetch, cfg.displayOrigin);
    const [runRes, msgRes] = await Promise.all([
      adapter.getCheckoutRun(input.runId),
      adapter.getCheckoutMessages(input.runId, 100),
    ]);
    if (!runRes.ok) {
      return {
        ok: false,
        code: runRes.code,
        detail: runRes.detail,
        upstreamCalls: 1,
      };
    }
    ctx.sql.exec(
      "UPDATE checkout_runs SET status = ?, last_payload_json = ?, updated_at = ? WHERE run_id = ?",
      runRes.run.status,
      JSON.stringify(runRes.run),
      Math.floor(Date.now() / 1000),
      input.runId,
    );
    return {
      ok: true,
      upstreamCalls: 2,
      runId: runRes.run.runId,
      status: runRes.run.status,
      run: asJson(runRes.run),
      messages: msgRes.ok ? msgRes.messages.map((m) => asJson(m)) : [],
    };
  },
);

export const crossmintCheckoutSubmitForm = mutation(
  {
    description: "Submit form answers (including protectedInputId handles from <CrossmintProtectedInput>) to an awaiting Crossmint checkout run.",
    input: object({
      runId: string({ minLength: 2 }),
      requestId: string({ minLength: 1 }),
      answers: record(json()),
      buyerId: string().optional(),
    }),
    output: CheckoutActionResult,
  },
  async (ctx: MandatePayMutationContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const buyerId = input.buyerId?.trim() || cfg.activeBuyerId;
    const cm = ctx.app.accounts.crossmint[0];
    if (!cm) {
      return { ok: false, code: "rail_misconfigured", detail: "Crossmint account is not linked.", upstreamCalls: 0 };
    }
    const gate = createSqlitePaymentGate(ctx.sql, cfg);
    const { adapter } = createCrossmintAdapterForAccount(cm, gate, buyerId, ctx.fetch, cfg.displayOrigin);
    const res = await adapter.submitCheckoutForm({
      runId: input.runId,
      requestId: input.requestId,
      answers: input.answers,
    });
    if (!res.ok) {
      return { ok: false, code: res.code, detail: res.detail, upstreamCalls: 0 };
    }
    return {
      ok: true,
      detail: "Submitted checkout form answers",
      upstreamCalls: 1,
      runId: input.runId,
      status: "submitted",
    };
  },
);

export const crossmintCheckoutCancel = mutation(
  {
    description: "Cancel an active Crossmint Agent Checkout run.",
    input: object({ runId: string({ minLength: 2 }), buyerId: string().optional() }),
    output: CheckoutActionResult,
  },
  async (ctx: MandatePayMutationContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const buyerId = input.buyerId?.trim() || cfg.activeBuyerId;
    const cm = ctx.app.accounts.crossmint[0];
    if (!cm) {
      return { ok: false, code: "rail_misconfigured", detail: "Crossmint account is not linked.", upstreamCalls: 0 };
    }
    const gate = createSqlitePaymentGate(ctx.sql, cfg);
    const { adapter } = createCrossmintAdapterForAccount(cm, gate, buyerId, ctx.fetch, cfg.displayOrigin);
    const res = await adapter.cancelCheckoutRun(input.runId);
    if (!res.ok) {
      return { ok: false, code: res.code, detail: res.detail, upstreamCalls: 1 };
    }
    ctx.sql.exec(
      "UPDATE checkout_runs SET status = 'cancelled', updated_at = ? WHERE run_id = ?",
      Math.floor(Date.now() / 1000),
      input.runId,
    );
    logAuditDecision(ctx.sql, {
      toolName: "crossmint.checkoutCancel",
      scope: "crossmint:checkout",
      outcome: "revoked",
      code: "cancelled",
      reason: `Cancelled checkout run ${input.runId}`,
      upstreamCalls: 1,
    });
    return {
      ok: true,
      detail: `Cancelled checkout run ${input.runId}`,
      upstreamCalls: 1,
      runId: input.runId,
      status: "cancelled",
    };
  },
);
