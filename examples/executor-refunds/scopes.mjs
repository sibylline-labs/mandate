/**
 * Custom Mandate v1 scope registry and tool-to-scope mapper for bounded
 * autonomous refunds (`refund:issue`).
 */

import { MANDATE_REGISTRY } from "@sibylline-labs/mandate";

export const REFUND_REGISTRY = {
  ...MANDATE_REGISTRY,
  "refund:issue": {
    params: {
      amount_cents: { type: "int", required: true, min: 1, max: 1_000_000 },
      currencies: { type: "set", required: true, values: ["CAD", "EUR", "GBP", "USD"] },
      merchant: { type: "ref", required: false },
    },
    role_eligible: false,
    enforcement_locus: "server",
    move_grace: null,
    internal: false,
    defaults: {},
    template: "Issue refunds up to {amount_cents} cents in {currencies}",
  },
};

export function mapRefundScope({ toolName, toolInput }) {
  if (toolName !== "refunds.issue") return null;

  const input = typeof toolInput === "object" && toolInput !== null ? toolInput : {};
  const amount = Number(input.amountCents);
  const currency = typeof input.currency === "string" ? input.currency.trim().toUpperCase() : "";
  if (!Number.isInteger(amount) || amount < 1 || currency.length === 0) {
    throw new Error("Invalid refund parameters");
  }

  const params = [`amount_cents=${amount}`, `currencies=${currency}`];
  if (typeof input.merchant === "string" && input.merchant.trim().length > 0) {
    params.push(`merchant=${input.merchant.trim()}`);
  }
  return `mandate:refund:issue?${params.join("&")}`;
}
