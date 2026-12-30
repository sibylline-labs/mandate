/**
 * Derive the amount and per-hop budgets of a spend from the signed scopes on a delegation line.
 */

import type { MandateNodeClaims } from "../claims/index.js";
import { coveringScope, decodeRegisteredScope, parseScope, printScope, type MandateNarrowsCtx } from "../scope/index.js";
import type { SpendBudget, SpendCap, SpendPlan } from "./types.js";

/** The integer `max` of a registered scope, or `null` when it carries none. */
function maxOf(scope: string, ctx: MandateNarrowsCtx): number | null {
  const decoded = decodeRegisteredScope(scope, ctx.registry);
  if (decoded === null || decoded.entry.params.max?.type !== "int") return null;
  const max = Number(decoded.params.get("max") ?? Number.NaN);
  return Number.isSafeInteger(max) && max >= 1 ? max : null;
}

/** `scope` with its `max` set to the least value the registry allows, so only its other limits matter. */
function withLeastMax(scope: string, ctx: MandateNarrowsCtx): string | null {
  const spec = decodeRegisteredScope(scope, ctx.registry)?.entry.params.max;
  const parts = parseScope(scope);
  if (spec?.type !== "int" || parts === null) return null;
  return printScope({ ...parts, params: parts.params.map(([k, v]) => [k, k === "max" ? String(spec.min) : v] as const) });
}

/** Two scopes with the same key state one cap: they differ at most in `max` and in URI scheme. */
function limitsKey(scope: string): string {
  const { domain, action, params } = parseScope(scope)!;
  return JSON.stringify([domain, action, params.filter(([k]) => k !== "max")]);
}

/**
 * The caps one hop puts on `spend`, a scope whose own `max` is the amount. Returns `null` when no
 * single scope covers the spend, or only uncapped ones do.
 *
 * Every scope whose limits other than `max` admit the spend is a cap on it, and all of them are
 * charged. So each signed `max` bounds everything its scope describes, overlapping scopes never add
 * up, and neither scope order nor the amount picks the cap. Scopes that differ only in `max` are
 * one cap, the largest.
 */
export function spendCapsOf(
  scopes: ReadonlyArray<string>,
  spend: string,
  ctx: MandateNarrowsCtx = {},
): ReadonlyArray<SpendCap> | null {
  const probe = maxOf(spend, ctx) === null ? null : withLeastMax(spend, ctx);
  if (probe === null) return null;

  const caps = new Map<string, SpendCap>();
  let covered = false;
  for (const scope of scopes) {
    const max = maxOf(scope, ctx);
    if (max === null || coveringScope([scope], probe, ctx) === null) continue;
    covered ||= coveringScope([scope], spend, ctx) !== null;
    const key = limitsKey(scope);
    const best = caps.get(key);
    if (best === undefined || max > best.max || (max === best.max && scope < best.scope)) caps.set(key, { scope, max });
  }
  return covered ? [...caps.values()].sort((a, b) => (a.scope < b.scope ? -1 : 1)) : null;
}

/**
 * Plan a spend of `scope` (whose own `max` is the amount) by the last mandate in `line`, which
 * lists the claims of every hop, root first. Each hop contributes every cap `spendCapsOf` finds.
 * Returns `null` when any hop has none: an uncapped hop is refused, not treated as unlimited.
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
    const caps = spendCapsOf(hop.scopes, scope, ctx);
    if (caps === null) return null;
    for (const cap of caps) budgets.push({ mandate_id: hop.id, ...cap });
  }
  return { scope, amount, exp: Math.min(...line.map((hop) => hop.exp)), budgets };
}
