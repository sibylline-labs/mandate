/** Per-hop spend ceilings and `max_uses` of a verified offline delegation chain. */

import { canonicalJson, sha256Base64Url, spendCapsOf, type MandateNarrowsCtx } from "@sibylline-labs/mandate";
import type { SpendHopBudget, SpendHopUse } from "./types.js";

export interface OfflineHopTerms {
  readonly scopes: ReadonlyArray<string>;
  readonly max_uses: number;
}

/** One budget for every cap a hop's scopes put on the payment, or `null` when none covers it. */
export function hopBudgetsOf(
  hopId: string,
  scopes: ReadonlyArray<string>,
  requiredScope: string,
  narrowsCtx: MandateNarrowsCtx,
): ReadonlyArray<SpendHopBudget> | null {
  const caps = spendCapsOf(scopes, requiredScope, narrowsCtx);
  return caps === null ? null : caps.map(({ scope, max }) => ({ hopId, scopeKey: scope, capCents: max }));
}

/**
 * Key every hop by its own canonical digest, leaf included, so spend an agent makes directly and
 * spend its sub-agents make count against the same caps and the same `max_uses`.
 */
export async function extractOfflineHops(
  rootDigest: string,
  root: OfflineHopTerms,
  links: ReadonlyArray<OfflineHopTerms & { readonly parent_digest: string }>,
  requiredScope: string,
  narrowsCtx: MandateNarrowsCtx,
): Promise<{ readonly budgets: ReadonlyArray<SpendHopBudget>; readonly uses: ReadonlyArray<SpendHopUse> } | null> {
  const budgets: Array<SpendHopBudget> = [];
  const uses: Array<SpendHopUse> = [];
  const pushHop = (hopId: string, terms: OfflineHopTerms): boolean => {
    const caps = hopBudgetsOf(hopId, terms.scopes, requiredScope, narrowsCtx);
    if (caps === null) return false;
    budgets.push(...caps);
    uses.push({ hopId, maxUses: terms.max_uses });
    return true;
  };
  if (!pushHop(rootDigest, root)) return null;
  for (let i = 0; i < links.length; i += 1) {
    const link = links[i]!;
    const hopId = i === links.length - 1 ? await sha256Base64Url(canonicalJson(link)) : links[i + 1]!.parent_digest;
    if (!pushHop(hopId, link)) return null;
  }
  return { budgets, uses };
}
