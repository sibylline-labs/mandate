import { mutation, object, query, string } from "apps";
import { redactSecrets } from "@sibylline-labs/mandate";
import type { MandatePayMutationContext, MandatePayQueryContext } from "./accounts.js";
import { logAuditDecision, resolveRuntimeConfig, verifyProofWithRuntimeConfig } from "./config.js";
import { createAgentCardAdapterForAccount, createCrossmintAdapterForAccount } from "./rail-helpers.js";
import { InspectProofResult, RevokeCascadeResult, VerifyProofResult } from "./schema.js";
import { safeDescribeScope } from "./scopes.js";
import { createSqlitePaymentGate } from "./sqlite-store.js";

function inspectProofShape(proofJson: string) {
  let parsed: unknown;
  try {
    parsed = JSON.parse(proofJson);
  } catch {
    return { validShape: false, error: "Invalid JSON document", linkCount: 0, scopes: [] };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { validShape: false, error: "Proof must be a JSON object", linkCount: 0, scopes: [] };
  }
  const obj = parsed as {
    version?: unknown;
    root?: {
      request?: {
        principal?: { _tag?: unknown; member_id?: unknown };
        exp?: unknown;
        max_depth?: unknown;
        max_uses?: unknown;
        scopes?: unknown;
      };
      webauthn?: { rpId?: unknown };
    };
    links?: unknown;
  };
  if (obj.version !== "mandate-proof@1" || typeof obj.root !== "object" || obj.root === null) {
    return { validShape: false, error: "Unsupported version (expected mandate-proof@1)", linkCount: 0, scopes: [] };
  }
  const req = obj.root.request;
  const links = Array.isArray(obj.links) ? obj.links : [];
  const rawScopes = Array.isArray(req?.scopes) ? req.scopes.filter((s): s is string => typeof s === "string") : [];
  const principal =
    req?.principal?._tag === "member" && typeof req.principal.member_id === "string"
      ? `member:${req.principal.member_id}`
      : undefined;

  return {
    validShape: true,
    ...(typeof obj.root.webauthn?.rpId === "string" ? { rpId: obj.root.webauthn.rpId } : {}),
    ...(principal ? { principal } : {}),
    ...(typeof req?.exp === "number" ? { exp: req.exp } : {}),
    ...(typeof req?.max_depth === "number" ? { maxDepth: req.max_depth } : {}),
    ...(typeof req?.max_uses === "number" ? { maxUses: req.max_uses } : {}),
    linkCount: links.length,
    scopes: rawScopes.map((scope) => {
      const description = safeDescribeScope(scope);
      return { scope, ...(description ? { description } : {}) };
    }),
  };
}

export const mandateInspect = query(
  {
    description: "Inspect a mandate-proof@1 JSON bundle and render human-readable scope descriptions.",
    input: object({ proofJson: string({ minLength: 2 }) }),
    output: InspectProofResult,
  },
  async (_ctx: MandatePayQueryContext, { proofJson }) => inspectProofShape(proofJson),
);

export const mandateVerify = query(
  {
    description: "Dry-run verify a mandate-proof@1 bundle against an optional required scope.",
    input: object({ proofJson: string({ minLength: 2 }), requiredScope: string().optional() }),
    output: VerifyProofResult,
  },
  async (ctx: MandatePayQueryContext, { proofJson, requiredScope }) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    let parsed: unknown;
    try {
      parsed = JSON.parse(proofJson);
    } catch {
      return { ok: false, code: "invalid_format", detail: "Proof is not valid JSON" };
    }
    const res = await verifyProofWithRuntimeConfig(parsed, cfg, requiredScope);
    if (!res.ok) {
      return {
        ok: false,
        code: res.code,
        detail: redactSecrets(res.detail),
        ...(requiredScope && safeDescribeScope(requiredScope) ? { description: safeDescribeScope(requiredScope) } : {}),
      };
    }
    const desc = res.coveredBy ? safeDescribeScope(res.coveredBy) : undefined;
    return {
      ok: true,
      detail: "Cryptographic Mandate verified",
      ...(res.coveredBy ? { coveredBy: res.coveredBy } : {}),
      ...(desc ? { description: desc } : {}),
      rootDigest: res.rootDigest,
      chainDigest: res.chainDigest,
      leafMaxUses: res.leaf.max_uses,
    };
  },
);

export const mandateRevokeRoot = mutation(
  {
    description: "1-click cascading kill-switch: revoke root + children in SQLite and cancel all active Crossmint order intents / checkouts and AgentCard virtual cards.",
    input: object({ rootDigest: string().optional() }),
    output: RevokeCascadeResult,
  },
  async (ctx: MandatePayMutationContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const gate = createSqlitePaymentGate(ctx.sql, cfg);
    const cm = ctx.app.accounts.crossmint[0];
    const ac = ctx.app.accounts.agentcard[0];

    if (cm !== undefined) {
      createCrossmintAdapterForAccount(cm, gate, cfg.activeBuyerId, ctx.fetch, cfg.displayOrigin);
    }
    if (ac !== undefined) {
      createAgentCardAdapterForAccount(ac, gate, ctx.fetch);
    }

    const targets = input.rootDigest?.trim()
      ? [input.rootDigest.trim()]
      : ctx.sql
          .exec<{ root_digest: string } & Record<string, string | number | null | ArrayBuffer>>(
            "SELECT DISTINCT root_digest FROM active_mandates WHERE revoked_at IS NULL",
          )
          .toArray()
          .map((r) => r.root_digest);

    const cascadedResources: Array<{
      rail: string;
      kind: string;
      resourceId: string;
      ok: boolean;
      status?: number;
      detail?: string;
    }> = [];

    const now = Math.floor(Date.now() / 1000);
    let revokedMandateCount = 0;

    for (const rootId of targets) {
      const cascade = await gate.revokeRoot(rootId);
      for (const item of cascade.resources) {
        cascadedResources.push(item);
      }
      const updated = ctx.sql.exec(
        "UPDATE active_mandates SET revoked_at = COALESCE(revoked_at, ?) WHERE root_digest = ?",
        now,
        rootId,
      );
      revokedMandateCount += updated.rowsWritten;
      ctx.sql.exec(
        "UPDATE checkout_runs SET status = 'cancelled', updated_at = ? WHERE root_digest = ? AND status NOT IN ('succeeded', 'cancelled', 'failed')",
        now,
        rootId,
      );
      logAuditDecision(ctx.sql, {
        toolName: "mandate.revokeRoot",
        scope: `root:${rootId.slice(0, 14)}`,
        outcome: "revoked",
        code: "root_revoked",
        reason: `Cascading kill-switch revoked root and ${cascade.resources.length} rail resource(s)`,
        upstreamCalls: cascade.resources.length,
        mandateDigest: rootId,
      });
    }

    if (targets.length === 0) {
      logAuditDecision(ctx.sql, {
        toolName: "mandate.revokeRoot",
        scope: "root:none",
        outcome: "revoked",
        code: "no_active_roots",
        reason: "Kill-switch armed; zero active roots were present",
        upstreamCalls: 0,
      });
    }

    return {
      ok: true,
      revokedRoots: targets,
      revokedMandateCount,
      cascadedResources,
    };
  },
);
