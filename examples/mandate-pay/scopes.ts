import {
  describeMandateScope,
  parseRef,
  type MandateRefOracle,
  type MandateRegistry,
} from "@sibylline-labs/mandate";
import { PAYMENT_MANDATE_REGISTRY } from "@sibylline-labs/mandate-payments";

export const BRIEF_READ_VERB = "brief:read" as const;

export const MANDATE_PAY_REGISTRY: MandateRegistry = {
  ...PAYMENT_MANDATE_REGISTRY,
  [BRIEF_READ_VERB]: {
    params: {
      topic: { type: "ref", required: true },
    },
    role_eligible: false,
    enforcement_locus: "server",
    move_grace: null,
    internal: false,
    defaults: {},
    template: "Read brief records under topic {topic}",
  },
};

/**
 * Hierarchical topic containment oracle on top of built-in `path:` / `url:` containment.
 * Allows `topic:travel` to cover `topic:travel/london-dec` and `topic:travel-london-dec`,
 * while rejecting cross-topic reads such as `topic:finance/payroll-q4`.
 */
export const briefRefContains: MandateRefOracle = (parent, child) => {
  if (parent.provider !== "topic" || child.provider !== "topic") return false;
  if (child.id === parent.id) return true;
  return child.id.startsWith(`${parent.id}/`) || child.id.startsWith(`${parent.id}-`);
};

export function buildBriefScope(topicRef: string): string {
  const clean = topicRef.trim();
  const parsed = parseRef(clean);
  const normalized = parsed !== null ? parsed.literal : `topic:${clean}`;
  return `mandate:brief:read?topic=${normalized}`;
}

export function safeDescribeScope(scope: string): string | undefined {
  try {
    return (
      describeMandateScope(scope, {
        registry: MANDATE_PAY_REGISTRY,
        refContains: briefRefContains,
      }) ?? undefined
    );
  } catch {
    return undefined;
  }
}
