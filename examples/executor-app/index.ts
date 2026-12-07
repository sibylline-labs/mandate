/**
 * Mandate for Executor — deployable Executor app (`defineApp`) demonstrating
 * `withMandateApprovals` on `review-refunds` and `github-merge`, plus Mandate
 * inspection, dry-run verification, authority requests, and SQLite audit history.
 */

import { array, boolean, defineApp, mutation, number, object, query, router, string } from "apps";
import { withMandateApprovals } from "@sibylline-labs/mandate-executor";
import type { MandateDemoAppConfig } from "./config.js";
import { createDemoTools } from "./demo-tools.js";
import { createDemoRuntimeState, dryRunVerifyProof, inspectProofJson, safeDescribe } from "./mandate-ops.js";
import { ConfigRecord, DecisionRecord, InspectSummary, SignPromptResult, VerifySummary } from "./schema.js";
import { mapDemoToolToScope } from "./scopes.js";

const runtime = createDemoRuntimeState();
const demoTools = createDemoTools(runtime);

export const issueRefund = demoTools.issueRefund;
export const listRefunds = demoTools.listRefunds;
export const mergePr = demoTools.mergePr;
export const listMerges = demoTools.listMerges;

export const configureMandate = mutation(
  {
    description: "Configure offline relying party (`expectedRpId`) and optional Tier 2 Authority URL.",
    input: object({
      authorityUrl: string().optional(),
      expectedRpId: string().optional(),
      expectedOrigin: string().optional(),
      allowInsecureHttp: boolean().optional(),
      defaultSession: string().optional(),
      signUrlTemplate: string().optional(),
    }),
    output: ConfigRecord,
  },
  async (ctx, input) => {
    const updated = runtime.updateConfig({
      ...(input.authorityUrl !== undefined ? { authorityUrl: input.authorityUrl || null } : {}),
      ...(input.expectedRpId !== undefined ? { expectedRpId: input.expectedRpId } : {}),
      ...(input.expectedOrigin !== undefined ? { expectedOrigin: input.expectedOrigin || null } : {}),
      ...(input.allowInsecureHttp !== undefined ? { allowInsecureHttp: input.allowInsecureHttp } : {}),
      ...(input.defaultSession !== undefined ? { defaultSession: input.defaultSession } : {}),
      ...(input.signUrlTemplate !== undefined ? { signUrlTemplate: input.signUrlTemplate || null } : {}),
    });
    ctx.sql.transaction((tx) => {
      tx.exec(
        `INSERT INTO mandate_config (id, authority_url, expected_rp_id, expected_origin, allow_insecure_http, default_session, sign_url_template, updated_at)
         VALUES (1, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           authority_url = excluded.authority_url,
           expected_rp_id = excluded.expected_rp_id,
           expected_origin = excluded.expected_origin,
           allow_insecure_http = excluded.allow_insecure_http,
           default_session = excluded.default_session,
           sign_url_template = excluded.sign_url_template,
           updated_at = excluded.updated_at`,
        updated.authorityUrl,
        updated.expectedRpId,
        updated.expectedOrigin,
        updated.allowInsecureHttp ? 1 : 0,
        updated.defaultSession,
        updated.signUrlTemplate,
        updated.updatedAt,
      );
    });
    return {
      ...(updated.authorityUrl ? { authorityUrl: updated.authorityUrl } : {}),
      expectedRpId: updated.expectedRpId,
      ...(updated.expectedOrigin ? { expectedOrigin: updated.expectedOrigin } : {}),
      allowInsecureHttp: updated.allowInsecureHttp,
      defaultSession: updated.defaultSession,
      ...(updated.signUrlTemplate ? { signUrlTemplate: updated.signUrlTemplate } : {}),
      updatedAt: updated.updatedAt,
    };
  },
);

export const getMandateConfig = query(
  {
    description: "Read the active Mandate verifier configuration.",
    input: object({}),
    output: ConfigRecord,
  },
  async () => {
    const c = runtime.config;
    return {
      ...(c.authorityUrl ? { authorityUrl: c.authorityUrl } : {}),
      expectedRpId: c.expectedRpId,
      ...(c.expectedOrigin ? { expectedOrigin: c.expectedOrigin } : {}),
      allowInsecureHttp: c.allowInsecureHttp,
      defaultSession: c.defaultSession,
      ...(c.signUrlTemplate ? { signUrlTemplate: c.signUrlTemplate } : {}),
      updatedAt: c.updatedAt,
    };
  },
);

export const inspectMandate = query(
  {
    description: "Inspect a Tier 1 offline Mandate proof JSON bundle and render human-readable scope descriptions.",
    input: object({ proofJson: string({ minLength: 2 }) }),
    output: InspectSummary,
  },
  async (_ctx, { proofJson }) => inspectProofJson(proofJson),
);

export const verifyMandate = query(
  {
    description: "Dry-run verify a Tier 1 offline Mandate proof against an optional required scope.",
    input: object({ proofJson: string({ minLength: 2 }), requiredScope: string().optional() }),
    output: VerifySummary,
  },
  async (_ctx, { proofJson, requiredScope }) => dryRunVerifyProof(proofJson, requiredScope, runtime.config),
);

export const requestMandateAuthority = mutation(
  {
    description: "Create a signing request (`sign_url`) for a target Mandate scope.",
    input: object({ scope: string({ minLength: 8 }), maxUses: number().default(1), maxDepth: number().default(1) }),
    output: SignPromptResult,
  },
  async (ctx, { scope, maxUses, maxDepth }) => {
    const prompt = await runtime.verifier.requestMandate(scope, { maxUses, maxDepth });
    const desc = safeDescribe(scope);
    const now = Math.floor(Date.now() / 1000);
    ctx.sql.transaction((tx) => {
      tx.exec(
        "INSERT INTO mandate_decisions (id, tool_name, decision, tier, code, scope, description, sign_url, request_id, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        `req_${crypto.randomUUID()}`,
        "mandate.requestAuthority",
        "pending_signature",
        "online",
        "missing_mandate",
        scope,
        desc ?? null,
        prompt.sign_url,
        prompt.request_id,
        prompt.sign_url ? "Signing ceremony URL issued" : "No authority configured; sign offline via passkey UI",
        now,
      );
    });
    return {
      scope,
      ...(desc ? { description: desc } : {}),
      ...(prompt.sign_url ? { signUrl: prompt.sign_url } : {}),
      ...(prompt.request_id ? { requestId: prompt.request_id } : {}),
      ...(prompt.expires_at !== null ? { expiresAt: prompt.expires_at } : {}),
    };
  },
);

export const recentMandateDecisions = query(
  {
    description: "List recent Mandate approval decisions (including blocked calls with sign_url) and SQLite audit history.",
    input: object({ limit: number().default(30) }),
    output: array(DecisionRecord),
  },
  async (ctx, { limit }) => {
    const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
    const dbRows = ctx.sql
      .exec<{
        id: string;
        tool_name: string;
        decision: string;
        tier: string | null;
        code: string | null;
        scope: string | null;
        description: string | null;
        sign_url: string | null;
        request_id: string | null;
        detail: string;
        created_at: number;
      }>("SELECT * FROM mandate_decisions ORDER BY created_at DESC LIMIT ?", safeLimit)
      .toArray()
      .map((row) => ({
        id: row.id,
        toolName: row.tool_name,
        decision: row.decision,
        ...(row.tier ? { tier: row.tier } : {}),
        ...(row.code ? { code: row.code } : {}),
        ...(row.scope ? { scope: row.scope } : {}),
        ...(row.description ? { description: row.description } : {}),
        ...(row.sign_url ? { signUrl: row.sign_url } : {}),
        ...(row.request_id ? { requestId: row.request_id } : {}),
        detail: row.detail,
        createdAt: row.created_at,
      }));
    return [...runtime.ringDecisions, ...dbRows]
      .sort((a, b) => b.createdAt - a.createdAt)
      .slice(0, safeLimit);
  },
);

export function createMandateDemoApp(initialConfig?: MandateDemoAppConfig) {
  if (initialConfig !== undefined) runtime.updateConfig(initialConfig);
  const baseTools = router({
    refunds: router({ issue: issueRefund, list: listRefunds }),
    github: router({ mergePr, listMerges }),
    mandate: router({
      configure: configureMandate,
      getConfig: getMandateConfig,
      inspect: inspectMandate,
      verify: verifyMandate,
      requestAuthority: requestMandateAuthority,
      recentDecisions: recentMandateDecisions,
    }),
  });
  return defineApp(
    {},
    {
      tools: withMandateApprovals(baseTools, mapDemoToolToScope, runtime.verifier, {
        filter: (_op, name) => name === "refunds.issue" || name === "github.mergePr",
        onDecision: (event) => runtime.recordApprovalDecision(event),
      }),
    },
  );
}

export default createMandateDemoApp();
