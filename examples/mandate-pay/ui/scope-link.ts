import { canonicalScope, MANDATE_MAX_SCOPES, mandateScopeRegistered } from "@sibylline-labs/mandate";
import { MANDATE_PAY_REGISTRY } from "../scopes.js";
import { AUTHORIZE_PRESETS } from "./authorize-presets.js";

/** Page query parameter carrying a requested scope; repeat it to request several. */
export const SCOPE_LINK_PARAM = "scope";

export type ScopeLink =
  | { readonly _tag: "none" }
  | { readonly _tag: "prefilled"; readonly scopes: ReadonlyArray<string> }
  | { readonly _tag: "refused"; readonly detail: string };

export interface AuthorizeDraft {
  readonly label: string;
  readonly scopes: ReadonlyArray<string>;
  readonly maxUses: string;
  readonly ttlSeconds: string;
}

/**
 * Read requested scopes from a page query string. Anyone can write a link, so the
 * query is untrusted: one scope this app cannot verify refuses the whole link, and
 * the refusal never repeats the refused value.
 */
export function parseScopeLink(search: string): ScopeLink {
  const requested = new URLSearchParams(search).getAll(SCOPE_LINK_PARAM);
  if (requested.length === 0) return { _tag: "none" };
  // An unencoded scope loses every parameter after its first `&`, which can widen it.
  if (search.replace(/^\?/, "").includes("?")) {
    return { _tag: "refused", detail: "Its scope is not URL-encoded, so limits may be missing from it." };
  }
  if (requested.length > MANDATE_MAX_SCOPES) {
    return { _tag: "refused", detail: `It asks for more than ${MANDATE_MAX_SCOPES} scopes.` };
  }
  const scopes = new Set<string>();
  for (const raw of requested) {
    const scope = canonicalScope(raw);
    if (scope === null || !mandateScopeRegistered(scope, { registry: MANDATE_PAY_REGISTRY })) {
      return { _tag: "refused", detail: "It asks for a scope this app does not recognize." };
    }
    scopes.add(scope);
  }
  return { _tag: "prefilled", scopes: [...scopes] };
}

/** Starting form values. A refused link starts empty so a preset is never mistaken for the request. */
export function draftFromScopeLink(link: ScopeLink): AuthorizeDraft {
  if (link._tag === "none") return AUTHORIZE_PRESETS[0];
  return {
    label: link._tag === "prefilled" ? "Linked request" : "",
    scopes: link._tag === "prefilled" ? link.scopes : [],
    maxUses: "1",
    ttlSeconds: "3600",
  };
}

export function readPageScopeLink(): ScopeLink {
  return typeof window === "undefined" ? { _tag: "none" } : parseScopeLink(window.location.search);
}

/** Drop a handled request from the address bar so returning to the form does not offer it again. */
export function clearPageScopeLink(): void {
  const url = new URL(window.location.href);
  url.searchParams.delete(SCOPE_LINK_PARAM);
  window.history.replaceState(null, "", url);
}
