/**
 * Mandate for Executor — deployable Executor app (`defineApp`) demonstrating
 * `withMandateApprovals` on `review-refunds` and `github-merge`, durable cold-isolate
 * configuration via SQLite hydration and optional app-account bindings, plus Mandate
 * inspection, dry-run verification, authority requests, and SQLite audit history.
 */

import { array, boolean, defineApp, mutation, number, object, query, router, string } from "apps";
import { withMandateApprovals } from "@sibylline-labs/mandate-executor";
import {
  extractAccountConfig,
  mandateAppRequirements,
  mandateAuthorityProvider,
  readPersistedConfig,
  resolveAccountFallbackConfig,
  resolveDemoConfig,
  toConfigRecord,
  writePersistedConfig,
  type MandateAppMutationContext,
  type MandateAppQueryContext,
  type MandateDemoAppConfig,
  type ResolvedDemoAppConfig,
} from "./config.js";
import { createDemoTools } from "./demo-tools.js";
import {
  createDemoRuntimeState,
  dryRunVerifyProof,
  hydrateRuntimeConfig,
  inspectProofJson,
  safeDescribe,
  type DemoRuntimeState,
} from "./mandate-ops.js";
import { ConfigRecord, DecisionRecord, InspectSummary, SignPromptResult, VerifySummary } from "./schema.js";
import { mapDemoToolToScope } from "./scopes.js";

export { mandateAppRequirements, mandateAuthorityProvider };

function createMandateOperations(runtime: DemoRuntimeState, baseConfig: ResolvedDemoAppConfig) {
  const demoTools = createDemoTools(runtime);

  const configureMandate = mutation(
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
    async (ctx: MandateAppMutationContext, input) => {
      const updated = ctx.sql.transaction((tx) => {
        const current =
          readPersistedConfig(tx, ctx.app.accounts.mandateAuthority) ?? resolveAccountFallbackConfig(baseConfig, ctx.app.accounts.mandateAuthority);
        const next: ResolvedDemoAppConfig = {
          ...current,
          ...(input.authorityUrl !== undefined ? { authorityUrl: input.authorityUrl.trim() || null } : {}),
          ...(input.expectedRpId !== undefined ? { expectedRpId: input.expectedRpId.trim() || current.expectedRpId } : {}),
          ...(input.expectedOrigin !== undefined ? { expectedOrigin: input.expectedOrigin.trim() || null } : {}),
          ...(input.allowInsecureHttp !== undefined ? { allowInsecureHttp: input.allowInsecureHttp } : {}),
          ...(input.defaultSession !== undefined ? { defaultSession: input.defaultSession.trim() || current.defaultSession } : {}),
          ...(input.signUrlTemplate !== undefined ? { signUrlTemplate: input.signUrlTemplate.trim() || null } : {}),
          updatedAt: Math.floor(Date.now() / 1000),
        };
        writePersistedConfig(tx, next);
        return next;
      });
      runtime.syncConfig(updated);
      return toConfigRecord(updated);
    },
  );

  const getMandateConfig = query(
    {
      description: "Read the active Mandate verifier configuration (hydrated from SQLite or linked app account).",
      input: object({}),
      output: ConfigRecord,
    },
    async (ctx: MandateAppQueryContext) => {
      const cfg = hydrateRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority, baseConfig, runtime);
      return toConfigRecord(cfg);
    },
  );

  const inspectMandate = query(
    {
      description: "Inspect a Tier 1 offline Mandate proof JSON bundle and render human-readable scope descriptions.",
      input: object({ proofJson: string({ minLength: 2 }) }),
      output: InspectSummary,
    },
    async (_ctx: MandateAppQueryContext, { proofJson }) => inspectProofJson(proofJson),
  );

  const verifyMandate = query(
    {
      description: "Dry-run verify a Tier 1 offline Mandate proof against an optional required scope.",
      input: object({ proofJson: string({ minLength: 2 }), requiredScope: string().optional() }),
      output: VerifySummary,
    },
    async (ctx: MandateAppQueryContext, { proofJson, requiredScope }) => {
      const cfg = hydrateRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority, baseConfig, runtime);
      return dryRunVerifyProof(proofJson, requiredScope, cfg);
    },
  );

  const requestMandateAuthority = mutation(
    {
      description:
        "Get a signing link (`signUrl`) for a target Mandate scope. Send it to the person who can approve; nothing is signed until they authorize with their passkey. No `signUrl` means no signing page is configured, so they sign in this app's own UI.",
      input: object({ scope: string({ minLength: 8 }), maxUses: number().default(1), maxDepth: number().default(1) }),
      output: SignPromptResult,
    },
    async (ctx: MandateAppMutationContext, { scope, maxUses, maxDepth }) => {
      hydrateRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority, baseConfig, runtime);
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

  const recentMandateDecisions = query(
    {
      description: "List recent Mandate approval decisions (including blocked calls with sign_url) and SQLite audit history.",
      input: object({ limit: number().default(30) }),
      output: array(DecisionRecord),
    },
    async (ctx: MandateAppQueryContext, { limit }) => {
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

  return {
    ...demoTools,
    configureMandate,
    getMandateConfig,
    inspectMandate,
    verifyMandate,
    requestMandateAuthority,
    recentMandateDecisions,
  };
}

const defaultBaseConfig = resolveDemoConfig();
const defaultOps = createMandateOperations(createDemoRuntimeState(), defaultBaseConfig);

export const issueRefund = defaultOps.issueRefund;
export const listRefunds = defaultOps.listRefunds;
export const mergePr = defaultOps.mergePr;
export const listMerges = defaultOps.listMerges;
export const configureMandate = defaultOps.configureMandate;
export const getMandateConfig = defaultOps.getMandateConfig;
export const inspectMandate = defaultOps.inspectMandate;
export const verifyMandate = defaultOps.verifyMandate;
export const requestMandateAuthority = defaultOps.requestMandateAuthority;
export const recentMandateDecisions = defaultOps.recentMandateDecisions;

export function createMandateDemoApp(initialConfig?: MandateDemoAppConfig) {
  const baseConfig = resolveDemoConfig(initialConfig);
  const runtime = createDemoRuntimeState(initialConfig);
  const ops = createMandateOperations(runtime, baseConfig);
  const baseTools = router({
    refunds: router({ issue: ops.issueRefund, list: ops.listRefunds }),
    github: router({ mergePr: ops.mergePr, listMerges: ops.listMerges }),
    mandate: router({
      configure: ops.configureMandate,
      getConfig: ops.getMandateConfig,
      inspect: ops.inspectMandate,
      verify: ops.verifyMandate,
      requestAuthority: ops.requestMandateAuthority,
      recentDecisions: ops.recentMandateDecisions,
    }),
  });
  const guardedTools = withMandateApprovals(baseTools, mapDemoToolToScope, runtime.verifier, {
    filter: (_op, name) => name === "refunds.issue" || name === "github.mergePr",
    onDecision: (event) => runtime.recordApprovalDecision(event),
  });

  let lastAccountKey: string | null = null;
  return defineApp(mandateAppRequirements, async (ctx) => {
    const accountPatch = extractAccountConfig(ctx.app.accounts.mandateAuthority);
    const linkedConfig = resolveAccountFallbackConfig(baseConfig, ctx.app.accounts.mandateAuthority);
    const accountKey = accountPatch === null ? null : JSON.stringify([accountPatch, linkedConfig.enrolledRootKeys]);
    if (accountKey !== lastAccountKey) {
      lastAccountKey = accountKey;
      runtime.syncConfig(linkedConfig);
    }
    return { tools: guardedTools };
  });
}

export default createMandateDemoApp();
