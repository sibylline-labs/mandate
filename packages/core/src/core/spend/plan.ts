/**
 * Derive the amount and per-hop budgets of a spend from the signed scopes on a delegation line.
 */

import type { MandateNodeClaims } from "../claims/index.js";
import {
  coveringScope,
  decodeRegisteredScope,
  parseScope,
  refContains,
  type MandateNarrowsCtx,
  type MandateParamSpec,
  type MandateRegisteredScope,
} from "../scope/index.js";
import type { SpendBudget, SpendCap, SpendPlan } from "./types.js";

/** The integer `max` of a decoded scope, or `null` when it carries none. */
function maxOf(scope: MandateRegisteredScope | null): number | null {
  if (scope?.entry.params.max?.type !== "int") return null;
  const max = Number(scope.params.get("max") ?? Number.NaN);
  return Number.isSafeInteger(max) ? max : null;
}

/** Whether a purchase stated as `value` could be one that `limit` describes. */
function mayMeet(spec: MandateParamSpec, limit: string, value: string, ctx: MandateNarrowsCtx): boolean {
  switch (spec.type) {
    case "set":
      return value.split(",").some((item) => limit.split(",").includes(item));
    case "ref":
    case "work_ref": {
      const oracle = ctx.refContains ?? ctx.workRefContains;
      return refContains(limit, value, oracle) || refContains(value, limit, oracle);
    }
    case "timestamp": {
      const [from, to] = limit.split("/") as [string, string];
      const [start, end] = value.split("/") as [string, string];
      return start < to && from < end;
    }
    case "int":
      return Number(value) <= Number(limit);
    case "level":
      return spec.values.indexOf(value) <= spec.values.indexOf(limit);
    case "enum":
      return value === limit;
  }
}

/**
 * The cap one signed scope puts on `spend`, or `null` when it carries no `max` or cannot describe
 * the spend. A limit the spend leaves out still counts, and so does a set, ref or time window that
 * overlaps the scope's: otherwise a buyer could drop the merchant from a purchase to escape that
 * merchant's cap. Two refs overlap when either contains the other.
 */
export function spendCapOf(scope: string, spend: string, ctx: MandateNarrowsCtx = {}): SpendCap | null {
  const cap = decodeRegisteredScope(scope, ctx.registry);
  const wanted = decodeRegisteredScope(spend, ctx.registry);
  const max = maxOf(cap);
  if (cap === null || wanted === null || max === null || cap.verb !== wanted.verb) return null;
  for (const [key, limit] of cap.params) {
    const value = wanted.params.get(key);
    if (key !== "max" && value !== undefined && !mayMeet(cap.entry.params[key]!, limit, value, ctx)) return null;
  }
  return { scope, max };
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
 * Every scope that may describe the spend is a cap on it, and all of them are charged. So each
 * signed `max` bounds everything its scope describes, overlapping scopes never add up, and neither
 * scope order nor the amount picks the cap. Scopes that differ only in `max` are one cap, the largest.
 */
export function spendCapsOf(
  scopes: ReadonlyArray<string>,
  spend: string,
  ctx: MandateNarrowsCtx = {},
): ReadonlyArray<SpendCap> | null {
  const caps = new Map<string, SpendCap>();
  let covered = false;
  for (const scope of scopes) {
    const cap = spendCapOf(scope, spend, ctx);
    if (cap === null) continue;
    covered ||= coveringScope([scope], spend, ctx) !== null;
    const key = limitsKey(scope);
    const best = caps.get(key);
    if (best === undefined || cap.max > best.max || (cap.max === best.max && scope < best.scope)) caps.set(key, cap);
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
  const amount = maxOf(decodeRegisteredScope(scope, ctx.registry));
  if (amount === null || amount < 1 || line.length === 0) return null;

  const budgets: Array<SpendBudget> = [];
  for (const hop of line) {
    const caps = spendCapsOf(hop.scopes, scope, ctx);
    if (caps === null) return null;
    for (const cap of caps) budgets.push({ mandate_id: hop.id, ...cap });
  }
  return { scope, amount, exp: Math.min(...line.map((hop) => hop.exp)), budgets };
}
