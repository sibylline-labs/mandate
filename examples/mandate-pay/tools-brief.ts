import { array, mutation, object, query, string } from "apps";
import { redactSecrets } from "@sibylline-labs/mandate";
import type { MandatePayMutationContext, MandatePayQueryContext } from "./accounts.js";
import {
  logAuditDecision,
  resolveRuntimeConfig,
  verifyProofWithRuntimeConfig,
  type SqlRowBase,
} from "./config.js";
import { resolveProofBundle } from "./rail-helpers.js";
import { BriefReadResult, BriefTopicSummary } from "./schema.js";
import { buildBriefScope } from "./scopes.js";

type BriefRow = SqlRowBase & {
  id: string;
  topic: string;
  title: string;
  classification: string;
  body: string;
  created_at: number;
};

export const briefListTopics = query(
  {
    description: "List available brief record topics and classifications (bodies require a verified brief:read Mandate).",
    input: object({}),
    output: array(BriefTopicSummary),
  },
  async (ctx: MandatePayQueryContext) => {
    return ctx.sql
      .exec<BriefRow>("SELECT id, topic, title, classification, created_at FROM brief_records ORDER BY created_at DESC, id ASC")
      .toArray()
      .map((r) => ({
        id: r.id,
        topic: r.topic,
        title: r.title,
        classification: r.classification,
        createdAt: r.created_at,
      }));
  },
);

export const briefRead = mutation(
  {
    description: "Read a brief record if and only if a verified Mandate proof covers its topic.",
    input: object({
      topic: string({ minLength: 1 }),
      mandateId: string().optional(),
      proofJson: string().optional(),
    }),
    output: BriefReadResult,
  },
  async (ctx: MandatePayMutationContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const clean = input.topic.trim();
    const record = ctx.sql
      .exec<BriefRow>("SELECT * FROM brief_records WHERE id = ? OR topic = ?", clean, clean)
      .toArray()[0];
    const targetTopic = record?.topic ?? (clean.includes(":") ? clean : `topic:${clean}`);
    const requiredScope = buildBriefScope(targetTopic);

    const bundle = resolveProofBundle(ctx.sql, {
      proofJson: input.proofJson,
      mandateId: input.mandateId,
      buyerId: cfg.activeBuyerId,
      preferScopePrefix: "brief:read",
    });

    if (bundle === null) {
      logAuditDecision(ctx.sql, {
        toolName: "brief.read",
        scope: requiredScope,
        outcome: "blocked",
        code: "not_covered",
        reason: "No active Mandate proof presented for brief.read",
        upstreamCalls: 0,
      });
      return {
        ok: false,
        code: "not_covered",
        detail: "No active Mandate covers this brief topic. Authorize a compound or brief:read Mandate first.",
        upstreamCalls: 0,
      };
    }

    if (bundle.row && bundle.row.revoked_at !== null) {
      logAuditDecision(ctx.sql, {
        toolName: "brief.read",
        scope: requiredScope,
        outcome: "blocked",
        code: "revoked",
        reason: "Mandate has been revoked",
        upstreamCalls: 0,
        mandateDigest: bundle.row.chain_digest,
      });
      return {
        ok: false,
        code: "revoked",
        detail: "Mandate root has been revoked",
        upstreamCalls: 0,
        mandateDigest: bundle.row.chain_digest,
      };
    }

    const res = await verifyProofWithRuntimeConfig(bundle.proof, cfg, requiredScope);

    if (!res.ok) {
      logAuditDecision(ctx.sql, {
        toolName: "brief.read",
        scope: requiredScope,
        outcome: "blocked",
        code: res.code,
        reason: res.detail,
        upstreamCalls: 0,
        ...(bundle.row ? { mandateDigest: bundle.row.chain_digest } : {}),
      });
      return {
        ok: false,
        code: res.code,
        detail: redactSecrets(res.detail),
        upstreamCalls: 0,
      };
    }

    const revokedCount =
      ctx.sql
        .exec<{ count: number } & SqlRowBase>(
          "SELECT COUNT(*) AS count FROM active_mandates WHERE root_digest = ? AND revoked_at IS NOT NULL",
          res.rootDigest,
        )
        .toArray()[0]?.count ?? 0;
    if (revokedCount > 0) {
      logAuditDecision(ctx.sql, {
        toolName: "brief.read",
        scope: requiredScope,
        outcome: "blocked",
        code: "revoked",
        reason: "Mandate root has been revoked",
        upstreamCalls: 0,
        mandateDigest: res.chainDigest,
      });
      return {
        ok: false,
        code: "revoked",
        detail: "Mandate root has been revoked",
        upstreamCalls: 0,
        mandateDigest: res.chainDigest,
      };
    }

    if (!record) {
      return {
        ok: false,
        code: "not_found",
        detail: `No brief record found for "${clean}"`,
        upstreamCalls: 0,
      };
    }

    logAuditDecision(ctx.sql, {
      toolName: "brief.read",
      scope: requiredScope,
      outcome: "allowed",
      code: "verified",
      reason: `Allowed brief read (${record.id}) via ${res.coveredBy ?? requiredScope}`,
      upstreamCalls: 0,
      mandateDigest: res.chainDigest,
    });

    return {
      ok: true,
      detail: `Verified brief read for ${record.id}`,
      upstreamCalls: 0,
      ...(res.coveredBy ? { coveredBy: res.coveredBy } : {}),
      mandateDigest: res.chainDigest,
      record: {
        id: record.id,
        topic: record.topic,
        title: record.title,
        classification: record.classification,
        body: record.body,
      },
    };
  },
);
