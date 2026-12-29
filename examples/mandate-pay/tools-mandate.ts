import { array, mutation, number, object, query, string } from "apps";
import { redactSecrets } from "@sibylline-labs/mandate";
import type { MandatePayMutationContext, MandatePayQueryContext } from "./accounts.js";
import { runRealAttackSimulations } from "./attack-lab.js";
import {
  logAuditDecision,
  resolveRuntimeConfig,
  setActiveBuyerInSql,
  toAuditDto,
  toCheckoutRunDto,
  verifyProofWithRuntimeConfig,
  type ActiveMandateRow,
  type AuditDecisionRow,
  type CheckoutRunRow,
} from "./config.js";
import { withUsage } from "./mandate-usage.js";
import { createCrossmintAdapterForAccount, extractSpendBounds, normalizeCrossmintEnv } from "./rail-helpers.js";
import {
  ActiveMandateRecord,
  AuditDecisionRecord,
  SimulateAttackResult,
  StatusSummary,
  StoreProofResult,
  UiConfigResult,
} from "./schema.js";
import { safeDescribeScope } from "./scopes.js";
import { createSqlitePaymentGate } from "./sqlite-store.js";

export const status = query(
  {
    description: "Inspect linked payment rails, active buyer handle, active Mandates, checkout runs, and recent audit decisions.",
    input: object({}),
    output: StatusSummary,
  },
  async (ctx: MandatePayQueryContext) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const cm = ctx.app.accounts.crossmint[0];
    const ac = ctx.app.accounts.agentcard[0];
    const mandates = await withUsage(
      ctx.sql,
      ctx.sql.exec<ActiveMandateRow>("SELECT * FROM active_mandates ORDER BY created_at DESC LIMIT 40").toArray(),
    );
    const decisions = ctx.sql
      .exec<AuditDecisionRow>("SELECT * FROM audit_decisions ORDER BY ts DESC LIMIT 40")
      .toArray()
      .map(toAuditDto);
    const runs = ctx.sql
      .exec<CheckoutRunRow>("SELECT * FROM checkout_runs ORDER BY updated_at DESC LIMIT 20")
      .toArray()
      .map(toCheckoutRunDto);

    return {
      crossmintLinked: cm !== undefined,
      crossmintEnv: normalizeCrossmintEnv(cm?.fields.environment),
      agentcardLinked: ac !== undefined,
      rpId: cfg.rpId,
      origin: cfg.displayOrigin,
      activeBuyerId: cfg.activeBuyerId,
      activeMandates: mandates,
      recentDecisions: decisions,
      checkoutRuns: runs,
    };
  },
);

export const mandateGetUiConfig = query(
  {
    description: "Read non-secret browser configuration and mint a short-lived Crossmint buyer JWT when Crossmint is linked.",
    input: object({ buyerId: string().optional() }),
    output: UiConfigResult,
  },
  async (ctx: MandatePayQueryContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const buyerId = input.buyerId?.trim() || cfg.activeBuyerId;
    const cm = ctx.app.accounts.crossmint[0];
    const ac = ctx.app.accounts.agentcard[0];

    let crossmintBuyerJwt: string | undefined;
    let crossmintAuthError: string | undefined;
    if (cm !== undefined) {
      try {
        const { mintBuyerJwt } = createCrossmintAdapterForAccount(
          cm,
          // Read-only stub gate only used to satisfy adapter constructor when minting JWT
          createSqlitePaymentGate(ctx.sql as never, cfg),
          buyerId,
          ctx.fetch,
          cfg.displayOrigin,
        );
        crossmintBuyerJwt = await mintBuyerJwt();
      } catch (err) {
        crossmintAuthError = err instanceof Error ? err.message : "Failed to mint Crossmint buyer JWT";
      }
    }

    return {
      rpId: cfg.rpId,
      origin: cfg.displayOrigin,
      ...(cm ? { crossmintClientKey: cm.fields.clientApiKey.trim() } : {}),
      crossmintEnv: normalizeCrossmintEnv(cm?.fields.environment),
      crossmintLinked: cm !== undefined,
      ...(crossmintBuyerJwt ? { crossmintBuyerJwt } : {}),
      ...(crossmintAuthError ? { crossmintAuthError } : {}),
      agentcardLinked: ac !== undefined,
      activeBuyerId: buyerId,
    };
  },
);

export const mandateSetBuyer = mutation(
  {
    description: "Switch the active buyer handle (e.g. buyer-1, buyer-2) for isolated buyer wallets and Mandates.",
    input: object({ buyerId: string({ minLength: 1 }) }),
    output: object({ activeBuyerId: string() }),
  },
  async (ctx: MandatePayMutationContext, { buyerId }) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const next = ctx.sql.transaction((tx) => setActiveBuyerInSql(tx, cfg, buyerId));
    return { activeBuyerId: next.activeBuyerId };
  },
);

export const mandateStoreProof = mutation(
  {
    description: "Verify a WebAuthn ES256 Mandate proof bundle offline and store it as an active root or attenuated child.",
    input: object({
      proofJson: string({ minLength: 2 }),
      label: string().optional(),
      kind: string().optional(),
      buyerId: string().optional(),
    }),
    output: StoreProofResult,
  },
  async (ctx: MandatePayMutationContext, input) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    const buyerId = input.buyerId?.trim() || cfg.activeBuyerId;
    let parsed: unknown;
    try {
      parsed = JSON.parse(input.proofJson);
    } catch {
      return { ok: false, code: "invalid_format", detail: "Proof is not valid JSON" };
    }

    const res = await verifyProofWithRuntimeConfig(parsed, cfg);
    if (!res.ok) {
      logAuditDecision(ctx.sql, {
        toolName: "mandate.storeProof",
        scope: "mandate-proof@1",
        outcome: "blocked",
        code: res.code,
        reason: res.detail,
        upstreamCalls: 0,
      });
      return { ok: false, code: res.code, detail: redactSecrets(res.detail) };
    }

    const revokedCount =
      ctx.sql
        .exec<{ count: number } & Record<string, string | number | null | ArrayBuffer>>(
          "SELECT COUNT(*) AS count FROM active_mandates WHERE root_digest = ? AND revoked_at IS NOT NULL",
          res.rootDigest,
        )
        .toArray()[0]?.count ?? 0;
    if (revokedCount > 0) {
      logAuditDecision(ctx.sql, {
        toolName: "mandate.storeProof",
        scope: res.leaf.scopes.join(" | "),
        outcome: "blocked",
        code: "revoked",
        reason: "Root Mandate has been revoked",
        upstreamCalls: 0,
        mandateDigest: res.chainDigest,
      });
      return { ok: false, code: "revoked", detail: "Root Mandate has already been revoked" };
    }

    const kind = input.kind === "child" || res.depth > 0 ? "child" : "root";
    const summaryParts = res.leaf.scopes.map((s) => safeDescribeScope(s) ?? s);
    const scopeSummary = summaryParts.join(" · ");
    const { maxCents, currency } = extractSpendBounds(res.leaf.scopes);
    const id = `mnd_${crypto.randomUUID()}`;
    const now = Math.floor(Date.now() / 1000);
    const label =
      input.label?.trim() ||
      (kind === "child" ? `Child Link (${res.leaf.scopes.length} scope)` : `Root Mandate (${buyerId})`);

    const row = ctx.sql.transaction((tx) => {
      tx.exec(
        `INSERT INTO active_mandates
         (id, label, root_digest, chain_digest, scope_summary, scopes_json, kind, proof_json, buyer_id, max_cents, currency, spent_cents, max_uses, uses_count, revoked_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, NULL, ?)`,
        id,
        label,
        res.rootDigest,
        res.chainDigest,
        scopeSummary,
        JSON.stringify(res.leaf.scopes),
        kind,
        input.proofJson,
        buyerId,
        maxCents,
        currency,
        res.leaf.max_uses,
        now,
      );
      logAuditDecision(tx, {
        toolName: "mandate.storeProof",
        scope: res.leaf.scopes.join(" | "),
        outcome: "allowed",
        code: "verified",
        reason: `Stored ${kind} Mandate (${buyerId})`,
        ...(maxCents > 0 ? { amountCents: maxCents, currency } : {}),
        upstreamCalls: 0,
        mandateDigest: res.chainDigest,
      });
      return tx.exec<ActiveMandateRow>("SELECT * FROM active_mandates WHERE id = ?", id).one();
    });

    const [mandate] = await withUsage(ctx.sql, [row]);
    return {
      ok: true,
      detail: `Verified & stored ${kind} Mandate`,
      ...(mandate ? { mandate } : {}),
    };
  },
);

export const mandateList = query(
  {
    description: "List stored root and attenuated child Mandates with live spend progress and revocation status.",
    input: object({ limit: number().default(30) }),
    output: array(ActiveMandateRecord),
  },
  async (ctx: MandatePayQueryContext, { limit }) => {
    const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
    return withUsage(
      ctx.sql,
      ctx.sql
        .exec<ActiveMandateRow>("SELECT * FROM active_mandates ORDER BY created_at DESC LIMIT ?", safeLimit)
        .toArray(),
    );
  },
);

export const mandateRecentAudit = query(
  {
    description: "List recent Mandate enforcement audit decisions.",
    input: object({ limit: number().default(40) }),
    output: array(AuditDecisionRecord),
  },
  async (ctx: MandatePayQueryContext, { limit }) => {
    const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
    return ctx.sql
      .exec<AuditDecisionRow>("SELECT * FROM audit_decisions ORDER BY ts DESC LIMIT ?", safeLimit)
      .toArray()
      .map(toAuditDto);
  },
);

export const mandateSimulateAttack = mutation(
  {
    description: "Run live cryptographic enforcement negative proofs (cap widening, cross-topic brief read, 1-byte tamper, over-cap draw) at 0 upstream calls.",
    input: object({}),
    output: SimulateAttackResult,
  },
  async (ctx: MandatePayMutationContext) => {
    const cfg = resolveRuntimeConfig(ctx.sql, ctx.app.accounts.mandateAuthority);
    return runRealAttackSimulations(ctx.sql, cfg);
  },
);
