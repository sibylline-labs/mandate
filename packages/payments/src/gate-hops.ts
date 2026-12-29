/** Per-hop spend ceilings and `max_uses` of a verified offline delegation chain. */

import { canonicalJson, coveringScope, sha256Base64Url, type MandateNarrowsCtx, type MandateRegistry } from "@sibylline-labs/mandate";
import { parsePaymentScopeMax } from "./scopes.js";
import type { SpendHopBudget, SpendHopUse } from "./types.js";

export interface OfflineHopTerms {
  readonly scopes: ReadonlyArray<string>;
  readonly max_uses: number;
}

/**
 * Key every hop by its own canonical digest, leaf included, so spend an agent makes directly and
 * spend its sub-agents make count against the same cap and the same `max_uses`.
 */
export async function extractOfflineHops(
  rootDigest: string,
  root: OfflineHopTerms,
  links: ReadonlyArray<OfflineHopTerms & { readonly parent_digest: string }>,
  requiredScope: string,
  narrowsCtx: MandateNarrowsCtx,
  registry: MandateRegistry,
): Promise<{ readonly budgets: ReadonlyArray<SpendHopBudget>; readonly uses: ReadonlyArray<SpendHopUse> } | null> {
  const budgets: Array<SpendHopBudget> = [];
  const uses: Array<SpendHopUse> = [];
  const pushHop = (hopId: string, terms: OfflineHopTerms): boolean => {
    const covered = coveringScope(terms.scopes, requiredScope, narrowsCtx);
    if (covered === null) return false;
    const capCents = parsePaymentScopeMax(covered, registry);
    if (capCents === null) return false;
    budgets.push({ hopId, scopeKey: covered, capCents });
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
