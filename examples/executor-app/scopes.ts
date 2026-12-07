/**
 * Custom Mandate v1 scope registry and tool-to-scope mappers for the
 * `review-refunds` and `github-merge` Executor demos.
 */

import { MANDATE_REGISTRY, type MandateRegistry } from "@sibylline-labs/mandate";
import type { ScopeMapperContext } from "@sibylline-labs/mandate-executor";

export const DEMO_MANDATE_REGISTRY: MandateRegistry = {
  ...MANDATE_REGISTRY,
  "refund:issue": {
    params: {
      amount_cents: { type: "int", required: true, min: 1, max: 10_000_000 },
      currencies: { type: "set", required: true, values: ["CAD", "EUR", "GBP", "USD"] },
    },
    role_eligible: false,
    enforcement_locus: "server",
    move_grace: null,
    internal: false,
    defaults: {},
    template: "Issue refund up to {amount_cents} cents in {currencies}",
  },
  "github:merge": {
    params: {
      branch: { type: "enum", required: false, values: ["develop", "main", "release"] },
      labels: { type: "set", required: false, values: ["approved", "docs", "hotfix", "release"] },
      repo: { type: "ref", required: true },
    },
    role_eligible: false,
    enforcement_locus: "server",
    move_grace: null,
    internal: false,
    defaults: {},
    template: "Merge pull request in {repo}",
  },
};

function normalizeCurrency(raw: unknown): string {
  return typeof raw === "string" ? raw.trim().toUpperCase() : "";
}

function normalizeLabels(raw: unknown): ReadonlyArray<string> {
  if (!Array.isArray(raw)) return [];
  const clean = raw
    .filter((item): item is string => typeof item === "string" && item.trim().length > 0)
    .map((item) => item.trim().toLowerCase());
  return [...new Set(clean)].sort();
}

/**
 * Map Executor demo tool calls (`refunds.issue`, `github.mergePr`) to canonical
 * Mandate v1 scope literals. Unmapped read/inspection tools return `null`.
 */
export function mapDemoToolToScope({ toolName, toolInput }: ScopeMapperContext<unknown>): string | null {
  const input = (typeof toolInput === "object" && toolInput !== null ? toolInput : {}) as Record<string, unknown>;

  if (toolName === "refunds.issue") {
    const amount = Number(input.amountCents);
    const currency = normalizeCurrency(input.currency);
    if (!Number.isInteger(amount) || amount < 1 || currency.length === 0) {
      throw new Error("Invalid refund parameters");
    }
    return `mandate:refund:issue?amount_cents=${amount}&currencies=${currency}`;
  }

  if (toolName === "github.mergePr") {
    const repo = typeof input.repo === "string" ? input.repo.trim() : "";
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
      throw new Error("Invalid GitHub repository slug");
    }
    const parts: Array<string> = [];
    if (typeof input.branch === "string" && input.branch.trim().length > 0) {
      parts.push(`branch=${input.branch.trim()}`);
    }
    const labels = normalizeLabels(input.labels);
    if (labels.length > 0) {
      parts.push(`labels=${labels.join(",")}`);
    }
    parts.push(`repo=github:${repo}`);
    return `mandate:github:merge?${parts.join("&")}`;
  }

  return null;
}
