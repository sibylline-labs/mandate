/**
 * Derive the amount and per-hop budgets of a spend from the signed scopes on a delegation line.
 */

import type { MandateNodeClaims } from "../claims/index.js";
import { coveringScope, decodeRegisteredScope, type MandateNarrowsCtx } from "../scope/index.js";
import type { SpendBudget, SpendPlan } from "./types.js";

/** The integer `max` of a registered scope, or `null` when it carries none. */
function maxOf(scope: string, ctx: MandateNarrowsCtx): number | null {
  const decoded = decodeRegisteredScope(scope, ctx.registry);
  if (decoded === null || decoded.entry.params.max?.type !== "int") return null;
  const max = Number(decoded.params.get("max") ?? Number.NaN);
  return Number.isSafeInteger(max) && max >= 1 ? max : null;
}

/**
 * Plan a spend of `scope` (whose own `max` is the amount) by the last mandate in `line`, which
 * lists the claims of every hop, root first. Returns `null` when any hop has no covering scope
 * with a `max`: an uncapped hop is refused, not treated as unlimited.
 *
 * When several scopes on one hop cover the spend, the one with the largest `max` is charged (the
 * least literal on a tie), so the choice never depends on the order they were signed in.
 */
export function planSpend(
  line: ReadonlyArray<Pick<MandateNodeClaims, "id" | "exp" | "scopes">>,
  scope: string,
  ctx: MandateNarrowsCtx = {},
): SpendPlan | null {
  const amount = maxOf(scope, ctx);
  if (amount === null || line.length === 0) return null;

  const budgets: Array<SpendBudget> = [];
  for (const hop of line) {
    let best: SpendBudget | null = null;
    for (const candidate of hop.scopes) {
      if (coveringScope([candidate], scope, ctx) === null) continue;
      const max = maxOf(candidate, ctx);
      if (max === null) continue;
      if (best === null || max > best.max || (max === best.max && candidate < best.scope)) {
        best = { mandate_id: hop.id, scope: candidate, max };
      }
    }
    if (best === null) return null;
    budgets.push(best);
  }
  return { scope, amount, exp: Math.min(...line.map((hop) => hop.exp)), budgets };
}
