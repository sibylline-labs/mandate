/**
 * Mandate scope URI parser and canonical printer.
 *
 * Canonical form: `mandate:<domain>:<action>[@<version>][?<key>=<value>(&<key>=<value>)*]`
 * Back-compat alias: `sr:us:mandate:<domain>:<action>[@<version>][?<key>=<value>(&<key>=<value>)*]`
 *
 * Invariants:
 *  - Parameter keys are sorted in UTF-16 code-point order.
 *  - No wildcards (`*`), no duplicate keys, max 512 chars, max 16 params, max 16 scopes.
 *  - Values carrying bearer prefixes (`mnd_` or `mct_`, any case) are rejected.
 *  - `parseScope` is total over `unknown` and returns `null` on invalid input.
 */

import { holdsMandateBearer } from "../errors/index.js";

export const MANDATE_SCOPE_SCHEME = "mandate" as const;
export const MANDATE_LEGACY_SCHEME = "sr:us:mandate" as const;
export const MANDATE_SCOPE_PREFIX = "mandate:";
export const MANDATE_LEGACY_SCOPE_PREFIX = "sr:us:mandate:";

export const MANDATE_SCOPE_MAX_LENGTH = 512;
export const MANDATE_SCOPE_MAX_PARAMS = 16;
export const MANDATE_MAX_SCOPES = 16;

export type MandateScopeScheme = typeof MANDATE_SCOPE_SCHEME | typeof MANDATE_LEGACY_SCHEME;

const SEGMENT_RE = /^[a-z][a-z0-9_]*$/;
const ACTION_RE = /^[a-z][a-z0-9_]*(?:@[1-9][0-9]*)?$/;
const KEY_RE = /^[a-z][a-z0-9_]*$/;
const VALUE_RE = /^[A-Za-z0-9._:/,-]+$/;

const isScopeValue = (value: string): boolean => VALUE_RE.test(value) && !holdsMandateBearer(value);

export interface MandateScopeParts {
  readonly scheme?: MandateScopeScheme;
  readonly domain: string;
  readonly action: string;
  /** Sorted in key code-point order. */
  readonly params: ReadonlyArray<readonly [key: string, value: string]>;
}

export interface ParsedMandateScope extends MandateScopeParts {
  readonly scheme: MandateScopeScheme;
}

/** Parse a `mandate:` or `sr:us:mandate:` scope literal, or return `null`. */
export function parseScope(raw: unknown): ParsedMandateScope | null {
  if (typeof raw !== "string" || raw.length > MANDATE_SCOPE_MAX_LENGTH) return null;

  let scheme: MandateScopeScheme;
  let rest: string;
  if (raw.startsWith(MANDATE_SCOPE_PREFIX)) {
    scheme = MANDATE_SCOPE_SCHEME;
    rest = raw.slice(MANDATE_SCOPE_PREFIX.length);
  } else if (raw.startsWith(MANDATE_LEGACY_SCOPE_PREFIX)) {
    scheme = MANDATE_LEGACY_SCHEME;
    rest = raw.slice(MANDATE_LEGACY_SCOPE_PREFIX.length);
  } else {
    return null;
  }

  const q = rest.indexOf("?");
  const verb = q === -1 ? rest : rest.slice(0, q);
  const query = q === -1 ? null : rest.slice(q + 1);
  const segments = verb.split(":");
  if (segments.length !== 2) return null;

  const [domain, action] = segments as [string, string];
  if (!SEGMENT_RE.test(domain) || !ACTION_RE.test(action)) return null;
  if (query === null) return { scheme, domain, action, params: [] };
  if (query.length === 0) return null;

  const pairs = query.split("&");
  if (pairs.length > MANDATE_SCOPE_MAX_PARAMS) return null;

  const params: Array<readonly [string, string]> = [];
  const seen = new Set<string>();
  for (const pair of pairs) {
    const eq = pair.indexOf("=");
    if (eq === -1) return null;
    const key = pair.slice(0, eq);
    const value = pair.slice(eq + 1);
    if (!KEY_RE.test(key) || !isScopeValue(value) || seen.has(key)) return null;
    seen.add(key);
    params.push([key, value]);
  }
  params.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return { scheme, domain, action, params };
}

/**
 * Print canonical scope literal for `parts`. Defaults to `parts.scheme ?? "mandate"`.
 * Throws `TypeError` when `parts` cannot round-trip through `parseScope`.
 */
export function printScope(parts: MandateScopeParts, schemeOverride?: MandateScopeScheme): string {
  const scheme = schemeOverride ?? parts.scheme ?? MANDATE_SCOPE_SCHEME;
  const prefix = `${scheme}:`;
  const verb = `${prefix}${parts.domain}:${parts.action}`;
  const sorted = [...parts.params].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const literal = sorted.length === 0 ? verb : `${verb}?${sorted.map(([k, v]) => `${k}=${v}`).join("&")}`;

  const reparsed = parseScope(literal);
  const same =
    reparsed !== null &&
    reparsed.scheme === scheme &&
    reparsed.domain === parts.domain &&
    reparsed.action === parts.action &&
    reparsed.params.length === sorted.length &&
    reparsed.params.every(([k, v], i) => k === sorted[i]![0] && v === sorted[i]![1]);
  if (!same) throw new TypeError("printScope: parts do not form a valid Mandate scope");
  return literal;
}

/**
 * Canonicalize any accepted scope literal (preserving its scheme unless `schemeOverride`
 * is specified), or return `null` when invalid.
 */
export function canonicalScope(raw: unknown, schemeOverride?: MandateScopeScheme): string | null {
  const parsed = parseScope(raw);
  return parsed === null ? null : printScope(parsed, schemeOverride ?? parsed.scheme);
}

/** Return `true` when `raw` is already in canonical scope form. */
export function isCanonicalScope(raw: unknown): raw is string {
  return typeof raw === "string" && canonicalScope(raw) === raw;
}

/** Split a scope for display: its `domain:action` verb and sorted params, or `null`. */
export function mandateScopeView(
  scope: unknown,
): { readonly scheme: MandateScopeScheme; readonly verb: string; readonly params: ReadonlyArray<readonly [string, string]> } | null {
  const parts = parseScope(scope);
  return parts === null ? null : { scheme: parts.scheme, verb: `${parts.domain}:${parts.action}`, params: parts.params };
}

export const parseMandateScope = parseScope;
export const printMandateScope = printScope;
export const canonicalMandateScope = canonicalScope;
