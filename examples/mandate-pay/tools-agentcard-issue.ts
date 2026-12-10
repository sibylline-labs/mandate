import { mutation, number, object, string } from "apps";
import type { MandatePayMutationContext } from "./accounts.js";
import { logAuditDecision, resolveRuntimeConfig, validateProofOriginAndRpId } from "./config.js";
import { asJson, createAgentCardAdapterForAccount, resolveProofBundle, toCurrency } from "./rail-helpers.js";
import { AgentCardResult } from "./schema.js";
import { createSqlitePaymentGate } from "./sqlite-store.js";

export const agentcardIssueCard = mutation(
  {
    description: "Issue a Mandate-gated AgentCard v2 virtual card (handles 202 async funding, redacts PAN/CVC, logs audit).",
    input: object({
      amountCents: number(),
      currency: string().default("USD"),
      type: string().default("single_use"),
      userId: string().optional(),
      mandateId: string().optional(),
      proofJson: string().optional(),
      idempotencyKey: string().optional(),
    }),
    output: AgentCardResult,
  },
  async (ctx: MandatePayMutationContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const ac = ctx.app.accounts.agentcard[0];
    if (!ac) {
      return { ok: false, code: "rail_misconfigured", detail: "AgentCard account is not linked.", upstreamCalls: 0 };
    }
    const currency = toCurrency(input.currency);
    const amountCents = Math.round(input.amountCents);
    const bundle = resolveProofBundle(ctx.sql, {
      proofJson: input.proofJson,
      mandateId: input.mandateId,
      buyerId: cfg.activeBuyerId,
      preferScopePrefix: "payments:spend",
    });
    if (!bundle) {
      logAuditDecision(ctx.sql, {
        toolName: "agentcard.issueCard",
        scope: `mandate:payments:spend?currency=${currency}&max=${amountCents}&rail=agentcard`,
        outcome: "blocked",
        code: "not_covered",
        reason: "No active Mandate proof found for agentcard.issueCard",
        amountCents,
        currency,
        upstreamCalls: 0,
      });
      return { ok: false, code: "not_covered", detail: "No active Mandate covers this spend.", upstreamCalls: 0 };
    }

    const originCheck = validateProofOriginAndRpId(bundle.proof, cfg);
    if (!originCheck.ok) {
      logAuditDecision(ctx.sql, {
        toolName: "agentcard.issueCard",
        scope: `mandate:payments:spend?currency=${currency}&max=${amountCents}&rail=agentcard`,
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
    const adapter = createAgentCardAdapterForAccount(ac, gate, ctx.fetch);
    const idempotencyKey = input.idempotencyKey ?? `ac_${crypto.randomUUID()}`;
    const res = await adapter.issueCard({
      credential: { kind: "offline", proof: bundle.proof },
      amountCents,
      currency,
      type: input.type === "multi_use" ? "multi_use" : "single_use",
      ...(input.userId ? { userId: input.userId } : {}),
      idempotencyKey,
    });
    if (!res.ok) {
      logAuditDecision(ctx.sql, {
        toolName: "agentcard.issueCard",
        scope: `mandate:payments:spend?currency=${currency}&max=${amountCents}&rail=agentcard`,
        outcome: "blocked",
        code: res.code,
        reason: res.detail,
        amountCents,
        currency,
        upstreamCalls: 0,
        ...(bundle.row ? { mandateDigest: bundle.row.chain_digest } : {}),
      });
      return { ok: false, code: res.code, detail: res.detail, upstreamCalls: 0 };
    }

    if (!res.pending) {
      ctx.sql.exec(
        `INSERT INTO checkout_runs
         (run_id, rail, buyer_id, mandate_digest, root_digest, merchant_url, task, max_cents, currency, status, order_intent_id, card_id, last_payload_json, updated_at)
         VALUES (?, 'agentcard', ?, ?, ?, 'agentcard://virtual-card', 'AgentCard virtual card issuance', ?, ?, ?, NULL, ?, ?, ?)
         ON CONFLICT(run_id) DO UPDATE SET status = excluded.status, card_id = excluded.card_id, updated_at = excluded.updated_at`,
        res.card.id,
        cfg.activeBuyerId,
        res.grant.chainDigest,
        res.grant.rootId,
        amountCents,
        currency,
        res.card.status,
        res.card.id,
        JSON.stringify(res.card),
        Math.floor(Date.now() / 1000),
      );
    }

    logAuditDecision(ctx.sql, {
      toolName: "agentcard.issueCard",
      scope: res.grant.scope,
      outcome: "allowed",
      code: res.pending ? "funding_in_progress" : "card_issued",
      reason: res.pending
        ? `Async funding started (idempotencyKey=${idempotencyKey})`
        : `Issued virtual card ${res.card.id} (**** ${res.card.last4})`,
      amountCents,
      currency,
      upstreamCalls: 1,
      mandateDigest: res.grant.chainDigest,
    });

    return {
      ok: true,
      upstreamCalls: 1,
      data: asJson(
        res.pending
          ? { pending: true, funding: res.funding, idempotencyKey }
          : { pending: false, card: res.card, idempotencyKey },
      ),
    };
  },
);
