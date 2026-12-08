/**
 * Worked `review-refunds` and `github-merge` Executor tool operations
 * backed by app-scoped SQLite (`ctx.sql`).
 */

import { array, mutation, number, object, query, string } from "apps";
import type { MandateAppMutationContext, MandateAppQueryContext } from "./config.js";
import { type DemoRuntimeState, safeDescribe } from "./mandate-ops.js";
import { MergeRecord, RefundRecord } from "./schema.js";
import { mapDemoToolToScope } from "./scopes.js";

export function createDemoTools(runtime: DemoRuntimeState) {
  const issueRefund = mutation(
    {
      description: "Issue a customer refund governed by a Mandate (`mandate:refund:issue`).",
      input: object({
        orderId: string({ minLength: 1, description: "Order identifier" }),
        amountCents: number({ description: "Refund amount in minor currency units (cents)" }),
        currency: string({ minLength: 3, description: "ISO currency code (USD, EUR, GBP, CAD)" }),
        reason: string().default("customer_request"),
        _mandate: string({ description: "Tier 1 offline proof JSON/base64url or Tier 2 online mnd_ handle" }).optional(),
        _mandateSession: string({ description: "Optional Tier 2 holder session id" }).optional(),
      }),
      output: RefundRecord,
    },
    async (ctx: MandateAppMutationContext, input) => {
      const id = `ref_${crypto.randomUUID()}`;
      const createdAt = Math.floor(Date.now() / 1000);
      const currency = input.currency.trim().toUpperCase();
      const meta = runtime.lastGrantMeta("refunds.issue");
      const scope = `mandate:refund:issue?amount_cents=${input.amountCents}&currencies=${currency}`;

      ctx.sql.transaction((tx) => {
        tx.exec(
          "INSERT INTO demo_refunds (id, order_id, amount_cents, currency, reason, mandate_tier, chain_digest, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
          id,
          input.orderId,
          input.amountCents,
          currency,
          input.reason,
          meta.tier,
          meta.chainDigest ?? null,
          createdAt,
        );
        tx.exec(
          "INSERT INTO mandate_decisions (id, tool_name, decision, tier, code, scope, description, sign_url, request_id, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
          `dec_${crypto.randomUUID()}`,
          "refunds.issue",
          "approved",
          meta.tier,
          null,
          scope,
          safeDescribe(scope) ?? null,
          null,
          null,
          `Executed refund ${id} (${input.amountCents} ${currency}) autonomously`,
          createdAt,
        );
      });

      return {
        id,
        orderId: input.orderId,
        amountCents: input.amountCents,
        currency,
        reason: input.reason,
        mandateTier: meta.tier,
        ...(meta.chainDigest ? { chainDigest: meta.chainDigest } : {}),
        createdAt,
      };
    },
  );

  const listRefunds = query(
    {
      description: "List autonomously executed refunds from SQLite.",
      input: object({ limit: number().default(25) }),
      output: array(RefundRecord),
    },
    async (ctx: MandateAppQueryContext, { limit }) => {
      const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
      return ctx.sql
        .exec<{
          id: string;
          order_id: string;
          amount_cents: number;
          currency: string;
          reason: string;
          mandate_tier: string;
          chain_digest: string | null;
          created_at: number;
        }>("SELECT * FROM demo_refunds ORDER BY created_at DESC LIMIT ?", safeLimit)
        .toArray()
        .map((row) => ({
          id: row.id,
          orderId: row.order_id,
          amountCents: row.amount_cents,
          currency: row.currency,
          reason: row.reason,
          mandateTier: row.mandate_tier,
          ...(row.chain_digest ? { chainDigest: row.chain_digest } : {}),
          createdAt: row.created_at,
        }));
    },
  );

  const mergePr = mutation(
    {
      description: "Merge a GitHub pull request governed by a Mandate (`mandate:github:merge`).",
      input: object({
        repo: string({ minLength: 3, description: "Repository slug (owner/name)" }),
        prNumber: number({ description: "Pull request number" }),
        branch: string().default("main"),
        labels: array(string()).default([]),
        _mandate: string({ description: "Tier 1 offline proof JSON/base64url or Tier 2 online mnd_ handle" }).optional(),
        _mandateSession: string({ description: "Optional Tier 2 holder session id" }).optional(),
      }),
      output: MergeRecord,
    },
    async (ctx: MandateAppMutationContext, input) => {
      const id = `mrg_${crypto.randomUUID()}`;
      const createdAt = Math.floor(Date.now() / 1000);
      const meta = runtime.lastGrantMeta("github.mergePr");
      const scope = mapDemoToolToScope({ toolName: "github.mergePr", toolInput: input }) ?? "mandate:github:merge";

      ctx.sql.transaction((tx) => {
        tx.exec(
          "INSERT INTO demo_merges (id, repo, pr_number, branch, labels_json, mandate_tier, chain_digest, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
          id,
          input.repo,
          input.prNumber,
          input.branch,
          JSON.stringify(input.labels),
          meta.tier,
          meta.chainDigest ?? null,
          createdAt,
        );
        tx.exec(
          "INSERT INTO mandate_decisions (id, tool_name, decision, tier, code, scope, description, sign_url, request_id, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
          `dec_${crypto.randomUUID()}`,
          "github.mergePr",
          "approved",
          meta.tier,
          null,
          scope,
          safeDescribe(scope) ?? null,
          null,
          null,
          `Merged ${input.repo} pull request ${input.prNumber} onto ${input.branch}`,
          createdAt,
        );
      });

      return {
        id,
        repo: input.repo,
        prNumber: input.prNumber,
        branch: input.branch,
        labels: [...input.labels],
        mandateTier: meta.tier,
        ...(meta.chainDigest ? { chainDigest: meta.chainDigest } : {}),
        createdAt,
      };
    },
  );

  const listMerges = query(
    {
      description: "List autonomously executed GitHub merges from SQLite.",
      input: object({ limit: number().default(25) }),
      output: array(MergeRecord),
    },
    async (ctx: MandateAppQueryContext, { limit }) => {
      const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
      return ctx.sql
        .exec<{
          id: string;
          repo: string;
          pr_number: number;
          branch: string;
          labels_json: string;
          mandate_tier: string;
          chain_digest: string | null;
          created_at: number;
        }>("SELECT * FROM demo_merges ORDER BY created_at DESC LIMIT ?", safeLimit)
        .toArray()
        .map((row) => ({
          id: row.id,
          repo: row.repo,
          prNumber: row.pr_number,
          branch: row.branch,
          labels: JSON.parse(row.labels_json) as string[],
          mandateTier: row.mandate_tier,
          ...(row.chain_digest ? { chainDigest: row.chain_digest } : {}),
          createdAt: row.created_at,
        }));
    },
  );

  return { issueRefund, listRefunds, mergePr, listMerges };
}
