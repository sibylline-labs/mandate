import { mutation, number, object, string } from "apps";
import type { MandatePayMutationContext } from "./accounts.js";
import { logAuditDecision, resolveRuntimeConfig, validateProofOriginAndRpId } from "./config.js";
import { asJson, createCrossmintAdapterForAccount, resolveProofBundle, toCurrency } from "./rail-helpers.js";
import { CheckoutActionResult } from "./schema.js";
import { createSqlitePaymentGate } from "./sqlite-store.js";

export const crossmintCheckoutStart = mutation(
  {
    description: "Start a Mandate-gated Crossmint Agent Checkout run (pre-flight cap & signature enforcement at 0 upstream calls on denial).",
    input: object({
      startUrl: string({ minLength: 4 }),
      task: string({ minLength: 2 }),
      maxCostCents: number(),
      currency: string().default("GBP"),
      buyerId: string().optional(),
      mandateId: string().optional(),
      proofJson: string().optional(),
      merchantRef: string().optional(),
      browserCountryCode: string().optional(),
      idempotencyKey: string().optional(),
    }),
    output: CheckoutActionResult,
  },
  async (ctx: MandatePayMutationContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const buyerId = input.buyerId?.trim() || cfg.activeBuyerId;
    const currency = toCurrency(input.currency);
    const amountCents = Math.round(input.maxCostCents);
    const cm = ctx.app.accounts.crossmint[0];
    if (!cm) {
      return {
        ok: false,
        code: "rail_misconfigured",
        detail: "Crossmint account is not linked in Executor Accounts.",
        upstreamCalls: 0,
      };
    }

    const bundle = resolveProofBundle(ctx.sql, {
      proofJson: input.proofJson,
      mandateId: input.mandateId,
      buyerId,
      preferScopePrefix: "payments:spend",
    });
    if (!bundle) {
      logAuditDecision(ctx.sql, {
        toolName: "crossmint.checkoutStart",
        scope: `mandate:payments:spend?currency=${currency}&max=${amountCents}&rail=crossmint`,
        outcome: "blocked",
        code: "not_covered",
        reason: "No active Mandate proof found for crossmint.checkoutStart",
        amountCents,
        currency,
        upstreamCalls: 0,
      });
      return {
        ok: false,
        code: "not_covered",
        detail: "No active Mandate covers this spend. Authorize one in the Authorize tab first.",
        upstreamCalls: 0,
      };
    }

    const originCheck = validateProofOriginAndRpId(bundle.proof, cfg);
    if (!originCheck.ok) {
      logAuditDecision(ctx.sql, {
        toolName: "crossmint.checkoutStart",
        scope: `mandate:payments:spend?currency=${currency}&max=${amountCents}&rail=crossmint`,
        outcome: "blocked",
        code: originCheck.code,
        reason: originCheck.detail,
        amountCents,
        currency,
        upstreamCalls: 0,
        ...(bundle.row ? { mandateDigest: bundle.row.chain_digest } : {}),
      });
      return { ok: false, code: originCheck.code, detail: originCheck.detail, upstreamCalls: 0 };
    }

    const gate = createSqlitePaymentGate(ctx.sql, cfg);
    const { adapter } = createCrossmintAdapterForAccount(cm, gate, buyerId, ctx.fetch, cfg.displayOrigin);
    const res = await adapter.startCheckoutRun({
      credential: { kind: "offline", proof: bundle.proof },
      startUrl: input.startUrl,
      task: input.task,
      maxCostCents: amountCents,
      currency,
      ...(input.merchantRef ? { merchantRef: input.merchantRef } : {}),
      ...(input.browserCountryCode ? { browserCountryCode: input.browserCountryCode } : {}),
      ...(input.idempotencyKey ? { idempotencyKey: input.idempotencyKey } : {}),
    });

    if (!res.ok) {
      logAuditDecision(ctx.sql, {
        toolName: "crossmint.checkoutStart",
        scope: `mandate:payments:spend?currency=${currency}&max=${amountCents}&rail=crossmint`,
        outcome: "blocked",
        code: res.code,
        reason: res.detail,
        amountCents,
        currency,
        upstreamCalls: 0,
        ...(bundle.row ? { mandateDigest: bundle.row.chain_digest } : {}),
      });
      return {
        ok: false,
        code: res.code,
        detail: res.detail,
        upstreamCalls: 0,
      };
    }

    const now = Math.floor(Date.now() / 1000);
    ctx.sql.exec(
      `INSERT INTO checkout_runs
       (run_id, rail, buyer_id, mandate_digest, root_digest, merchant_url, task, max_cents, currency, status, order_intent_id, card_id, last_payload_json, updated_at)
       VALUES (?, 'crossmint', ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
       ON CONFLICT(run_id) DO UPDATE SET
         status = excluded.status,
         last_payload_json = excluded.last_payload_json,
         updated_at = excluded.updated_at`,
      res.run.runId,
      buyerId,
      res.grant.chainDigest,
      res.grant.rootId,
      input.startUrl,
      input.task,
      amountCents,
      currency,
      res.run.status,
      JSON.stringify(res.run),
      now,
    );
    logAuditDecision(ctx.sql, {
      toolName: "crossmint.checkoutStart",
      scope: res.grant.scope,
      outcome: "allowed",
      code: "checkout_started",
      reason: `Started Crossmint checkout run ${res.run.runId}`,
      amountCents,
      currency,
      upstreamCalls: 1,
      mandateDigest: res.grant.chainDigest,
    });

    return {
      ok: true,
      detail: `Started checkout run ${res.run.runId}`,
      upstreamCalls: 1,
      runId: res.run.runId,
      status: res.run.status,
      run: asJson(res.run),
    };
  },
);
