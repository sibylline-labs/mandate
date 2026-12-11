import { mutation, number, object, string } from "apps";
import { hasPendingVerification, type CrossmintOrderIntent } from "@sibylline-labs/mandate-payments";
import type { MandatePayMutationContext } from "./accounts.js";
import { logAuditDecision, resolveRuntimeConfig, validateProofOriginAndRpId } from "./config.js";
import { asJson, createCrossmintAdapterForAccount, resolveProofBundle, toCurrency } from "./rail-helpers.js";
import { CheckoutActionResult } from "./schema.js";
import { createSqlitePaymentGate } from "./sqlite-store.js";

function hasActiveCardRail(intent: CrossmintOrderIntent): boolean {
  return (
    Array.isArray(intent.rails) &&
    intent.rails.some((r) => r.status === "active" && (r.rail === "encrypted-card" || r.rail === "agentic-token"))
  );
}

export const crossmintCheckoutPay = mutation(
  {
    description: "Create a Mandate-gated Crossmint Order Intent and submit payment (pausing for <OrderIntentVerification> when pending_verification).",
    input: object({
      runId: string({ minLength: 2 }),
      requestId: string({ minLength: 1 }),
      paymentMethodId: string({ minLength: 1 }),
      amountCents: number(),
      currency: string().default("GBP"),
      merchantName: string().default("Merchant"),
      merchantUrl: string().default("https://example.com"),
      merchantCountryCode: string().default("GB"),
      buyerId: string().optional(),
      mandateId: string().optional(),
      proofJson: string().optional(),
      orderIntentId: string().optional(),
    }),
    output: CheckoutActionResult,
  },
  async (ctx: MandatePayMutationContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const buyerId = input.buyerId?.trim() || cfg.activeBuyerId;
    const currency = toCurrency(input.currency);
    const amountCents = Math.round(input.amountCents);
    const cm = ctx.app.accounts.crossmint[0];
    if (!cm) {
      return { ok: false, code: "rail_misconfigured", detail: "Crossmint account is not linked.", upstreamCalls: 0 };
    }

    const gate = createSqlitePaymentGate(ctx.sql, cfg);
    const { adapter } = createCrossmintAdapterForAccount(cm, gate, buyerId, ctx.fetch, cfg.displayOrigin);

    const existingRunIntent = ctx.sql
      .exec<{ order_intent_id: string | null } & Record<string, string | number | null | ArrayBuffer>>(
        "SELECT order_intent_id FROM checkout_runs WHERE run_id = ?",
        input.runId,
      )
      .toArray()[0]?.order_intent_id;
    let intentId = input.orderIntentId?.trim() || existingRunIntent?.trim() || undefined;
    let orderIntentObj: unknown = undefined;
    let upstreamCalls = 0;

    if (!intentId) {
      const bundle = resolveProofBundle(ctx.sql, {
        proofJson: input.proofJson,
        mandateId: input.mandateId,
        buyerId,
        preferScopePrefix: "payments:spend",
      });
      if (!bundle) {
        logAuditDecision(ctx.sql, {
          toolName: "crossmint.checkoutPay",
          scope: `mandate:payments:spend?currency=${currency}&max=${amountCents}&rail=crossmint`,
          outcome: "blocked",
          code: "not_covered",
          reason: "No active Mandate proof found for crossmint.checkoutPay",
          amountCents,
          currency,
          upstreamCalls: 0,
        });
        return { ok: false, code: "not_covered", detail: "No active Mandate proof found.", upstreamCalls: 0 };
      }

      const originCheck = validateProofOriginAndRpId(bundle.proof, cfg);
      if (!originCheck.ok) {
        logAuditDecision(ctx.sql, {
          toolName: "crossmint.checkoutPay",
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

      const created = await adapter.createOrderIntent({
        credential: { kind: "offline", proof: bundle.proof },
        paymentMethodId: input.paymentMethodId,
        amountCents,
        currency,
        merchant: {
          name: input.merchantName,
          url: input.merchantUrl,
          countryCode: input.merchantCountryCode,
        },
        summary: `Mandate Pay checkout ${input.runId}`,
      });
      if (!created.ok) {
        logAuditDecision(ctx.sql, {
          toolName: "crossmint.checkoutPay",
          scope: `mandate:payments:spend?currency=${currency}&max=${amountCents}&rail=crossmint`,
          outcome: "blocked",
          code: created.code,
          reason: created.detail,
          amountCents,
          currency,
          upstreamCalls: 0,
          ...(bundle.row ? { mandateDigest: bundle.row.chain_digest } : {}),
        });
        return { ok: false, code: created.code, detail: created.detail, upstreamCalls: 0 };
      }
      upstreamCalls += 1;
      intentId = created.intent.orderIntentId;
      orderIntentObj = created.intent;
      ctx.sql.exec(
        "UPDATE checkout_runs SET order_intent_id = ?, updated_at = ? WHERE run_id = ?",
        intentId,
        Math.floor(Date.now() / 1000),
        input.runId,
      );
      if (hasPendingVerification(created.intent) && !hasActiveCardRail(created.intent)) {
        return {
          ok: true,
          stage: "pending_verification",
          detail: "Order intent requires cardholder verification",
          upstreamCalls,
          runId: input.runId,
          orderIntentId: intentId,
          orderIntent: asJson(created.intent),
          status: "awaiting_verification",
        };
      }
    } else {
      const refreshed = await adapter.getOrderIntent(intentId);
      if (!refreshed.ok) {
        return { ok: false, code: refreshed.code, detail: refreshed.detail, upstreamCalls: 1 };
      }
      upstreamCalls += 1;
      orderIntentObj = refreshed.intent;
      if (hasPendingVerification(refreshed.intent) && !hasActiveCardRail(refreshed.intent)) {
        return {
          ok: true,
          stage: "pending_verification",
          detail: "Order intent still awaiting cardholder verification",
          upstreamCalls,
          runId: input.runId,
          orderIntentId: intentId,
          orderIntent: asJson(refreshed.intent),
          status: "awaiting_verification",
        };
      }
    }

    const paid = await adapter.submitCheckoutPayment({
      runId: input.runId,
      requestId: input.requestId,
      orderIntentId: intentId,
    });
    if (!paid.ok) {
      return { ok: false, code: paid.code, detail: paid.detail, upstreamCalls };
    }
    upstreamCalls += 1;
    ctx.sql.exec(
      "UPDATE checkout_runs SET status = 'payment_submitted', updated_at = ? WHERE run_id = ?",
      Math.floor(Date.now() / 1000),
      input.runId,
    );
    logAuditDecision(ctx.sql, {
      toolName: "crossmint.checkoutPay",
      scope: `mandate:payments:spend?currency=${currency}&max=${amountCents}&rail=crossmint`,
      outcome: "allowed",
      code: "payment_submitted",
      reason: `Submitted verified order intent ${intentId} to run ${input.runId}`,
      amountCents,
      currency,
      upstreamCalls,
    });

    return {
      ok: true,
      stage: "submitted",
      detail: `Submitted order intent ${intentId}`,
      upstreamCalls,
      runId: input.runId,
      orderIntentId: intentId,
      ...(orderIntentObj !== undefined ? { orderIntent: asJson(orderIntentObj) } : {}),
      status: "payment_submitted",
    };
  },
);
