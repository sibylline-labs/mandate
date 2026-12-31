/**
 * `narrows()`: 6-type partial-order containment lattice for Mandate v1 scopes.
 *
 * A child scope is covered when ONE parent scope covers the whole of it (no
 * merging parameters across parent scopes). Every parent scope is scanned and
 * `coveringScope` returns the lexicographically least covering literal so
 * evaluation is independent of bundle ordering.
 */

import { parseScope, type MandateScopeScheme, type ParsedMandateScope } from "./grammar.js";
import { checkedRefContains, checkScopeRef, type CheckedRef, type MandateRefOracle } from "./ref.js";
import { MANDATE_REGISTRY } from "./registry.js";
import { isRefParamSpec, type MandateParamSpec, type MandateRegistry, type MandateRegistryEntry } from "./registry-schema.js";

export interface MandateNarrowsCtx {
  /** Defaults to `MANDATE_REGISTRY`. */
  readonly registry?: MandateRegistry;
  /** Pluggable containment oracle for distinct `ref` / `work_ref` values. */
  readonly refContains?: MandateRefOracle;
  /** Compatibility alias for `refContains`. */
  readonly workRefContains?: MandateRefOracle;
}

export interface MandateRegisteredScope {
  readonly literal: string;
  readonly scheme: MandateScopeScheme;
  readonly verb: string;
  readonly entry: MandateRegistryEntry;
  readonly version: number | null;
  readonly params: ReadonlyMap<string, string>;
}

/** A decoded scope with its refs checked, so that comparing it with many others checks nothing again. */
interface DecodedScope {
  readonly scope: MandateRegisteredScope;
  readonly refs: ReadonlyMap<string, CheckedRef>;
}

type RefSpec = Extract<MandateParamSpec, { readonly type: "ref" | "work_ref" }>;
type ValueSpec = Exclude<MandateParamSpec, RefSpec>;

const isRefSpec = (spec: MandateParamSpec): spec is RefSpec => isRefParamSpec(spec);

const INT_RE = /^(?:0|[1-9][0-9]{0,15})$/;
const ISO_DATE = String.raw`(?:(?:\d\d[2468][048]|\d\d[13579][26]|\d\d0[48]|[02468][048]00|[13579][26]00)-02-29|\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\d|3[01])|(?:0[469]|11)-(?:0[1-9]|[12]\d|30)|02-(?:0[1-9]|1\d|2[0-8])))`;
const INSTANT = `${ISO_DATE}T(?:[01]\\d|2[0-3]):[0-5]\\d:[0-5]\\dZ`;
const INTERVAL_RE = new RegExp(`^(${INSTANT})/(${INSTANT})$`);

function parseInterval(value: string): readonly [string, string] | null {
  const m = INTERVAL_RE.exec(value);
  return m !== null && m[1]! < m[2]! ? [m[1]!, m[2]!] : null;
}

function valueOk(spec: ValueSpec, value: string): boolean {
  switch (spec.type) {
    case "int": {
      if (!INT_RE.test(value)) return false;
      const n = Number(value);
      return Number.isSafeInteger(n) && n >= spec.min && n <= spec.max;
    }
    case "timestamp":
      return parseInterval(value) !== null;
    case "set": {
      const items = value.split(",");
      return items.every((item, i) => item !== "" && (i === 0 || items[i - 1]! < item) && (spec.values?.includes(item) ?? true));
    }
    case "enum":
      return spec.values?.includes(value) ?? true;
    case "level":
      return spec.values.includes(value);
  }
}

function within(spec: ValueSpec, parent: string, child: string): boolean {
  switch (spec.type) {
    case "int":
      return Number(child) <= Number(parent);
    case "timestamp": {
      const [ps, pe] = parseInterval(parent)!;
      const [cs, ce] = parseInterval(child)!;
      return cs >= ps && ce <= pe;
    }
    case "set": {
      if (child === parent) return true;
      const allowed = parent.split(",");
      return child.split(",").every((item) => allowed.includes(item));
    }
    case "enum":
      return child === parent;
    case "level":
      return spec.values.indexOf(child) <= spec.values.indexOf(parent);
  }
}

/** The canonical literal of a parsed scope: `canonicalScope` without parsing it again. */
function literalOf({ scheme, domain, action, params }: ParsedMandateScope): string {
  let literal = `${scheme}:${domain}:${action}`;
  let separator = "?";
  for (const [key, value] of params) {
    literal += `${separator}${key}=${value}`;
    separator = "&";
  }
  return literal;
}

/** Decode a canonical scope literal against `registry`, or return `null`. */
export function decodeRegisteredScope(
  raw: unknown,
  registry: MandateRegistry = MANDATE_REGISTRY,
): MandateRegisteredScope | null {
  return decodeInto(raw, registry, null);
}

/** Decode `raw`, adding each of its checked refs to `refs` when the caller will compare them. */
function decodeInto(raw: unknown, registry: MandateRegistry, refs: Map<string, CheckedRef> | null): MandateRegisteredScope | null {
  const parts = parseScope(raw);
  if (parts === null || literalOf(parts) !== raw) return null;

  const at = parts.action.indexOf("@");
  const verb = `${parts.domain}:${at === -1 ? parts.action : parts.action.slice(0, at)}`;
  const entry = Object.hasOwn(registry, verb) ? registry[verb] : undefined;
  if (entry === undefined) return null;

  const version = at === -1 ? null : Number(parts.action.slice(at + 1));
  if (entry.role ? version === null || !Object.hasOwn(entry.role.versions, String(version)) : version !== null) {
    return null;
  }

  const params = new Map(parts.params);
  for (const [key, value] of params) {
    const spec = Object.hasOwn(entry.params, key) ? entry.params[key] : undefined;
    if (spec === undefined) return null;
    if (isRefSpec(spec)) {
      const ref = checkScopeRef(value);
      if (ref === null) return null;
      refs?.set(key, ref);
    } else if (!valueOk(spec, value)) return null;
  }
  for (const key of Object.keys(entry.params)) {
    if (entry.params[key]!.required && !params.has(key)) return null;
  }
  for (const group of entry.exactly_one_of ?? []) {
    if (group.filter((key) => params.has(key)).length !== 1) return null;
  }

  return { literal: raw as string, scheme: parts.scheme, verb, entry, version, params };
}

function decode(raw: unknown, registry: MandateRegistry | undefined): DecodedScope | null {
  const refs = new Map<string, CheckedRef>();
  const scope = decodeInto(raw, registry ?? MANDATE_REGISTRY, refs);
  return scope === null ? null : { scope, refs };
}

/** Return `true` when `scope` names a registered verb with valid canonical parameters. */
export function mandateScopeRegistered(scope: unknown, ctx: MandateNarrowsCtx = {}): boolean {
  return decodeRegisteredScope(scope, ctx.registry) !== null;
}

function oracleOf(ctx: MandateNarrowsCtx): MandateRefOracle | undefined {
  return ctx.refContains ?? ctx.workRefContains;
}

function refCovers(parent: DecodedScope, child: DecodedScope, key: string, oracle: MandateRefOracle | undefined): boolean {
  const [p, c] = [parent.refs.get(key), child.refs.get(key)];
  return p !== undefined && c !== undefined && checkedRefContains(p, c, oracle);
}

function covers(parent: DecodedScope, child: DecodedScope, oracle: MandateRefOracle | undefined): boolean {
  const { entry, params, verb, version } = parent.scope;
  if (entry.role === undefined) {
    if (child.scope.verb !== verb) return false;
    // Decoding refused any key the entry does not declare. A key the parent leaves out bounds nothing.
    for (const [key, bound] of params) {
      const spec = entry.params[key]!;
      if (isRefSpec(spec)) {
        if (!refCovers(parent, child, key, oracle)) return false;
      } else {
        const value = child.scope.params.get(key);
        if (value === undefined || !within(spec, bound, value)) return false;
      }
    }
    return true;
  }
  if (!refCovers(parent, child, "work_ref", oracle)) return false;
  if (child.scope.entry.role) return child.scope.verb === verb && child.scope.version! <= version!;
  return child.scope.entry.role_eligible && entry.role.versions[String(version)]!.includes(child.scope.verb);
}

/** Decode every scope in `scopes` that is registered, once each. The caller keeps the result for one call only. */
function decodeAll(scopes: ReadonlyArray<unknown>, registry: MandateRegistry | undefined): ReadonlyArray<DecodedScope> {
  const decoded: Array<DecodedScope> = [];
  for (const raw of scopes) {
    const scope = decode(raw, registry);
    if (scope !== null) decoded.push(scope);
  }
  return decoded;
}

function leastCovering(
  parents: ReadonlyArray<DecodedScope>,
  childScope: unknown,
  ctx: MandateNarrowsCtx,
): string | null {
  const child = decode(childScope, ctx.registry);
  if (child === null) return null;
  const oracle = oracleOf(ctx);
  let best: string | null = null;
  for (const parent of parents) {
    const { literal } = parent.scope;
    if (covers(parent, child, oracle) && (best === null || literal < best)) best = literal;
  }
  return best;
}

/**
 * Return the lexicographically least parent scope literal covering `childScope`, or `null`.
 */
export function coveringScope(
  parentScopes: ReadonlyArray<unknown>,
  childScope: unknown,
  ctx: MandateNarrowsCtx = {},
): string | null {
  return leastCovering(decodeAll(parentScopes, ctx.registry), childScope, ctx);
}

/** Return `true` when one parent scope covers the entirety of `childScope`. */
export function narrows(parentScopes: ReadonlyArray<unknown>, childScope: unknown, ctx: MandateNarrowsCtx = {}): boolean {
  return coveringScope(parentScopes, childScope, ctx) !== null;
}

/** Return `true` when `childScopes` is non-empty and every child scope is covered by `parentScopes`. */
export function narrowsAll(
  parentScopes: ReadonlyArray<unknown>,
  childScopes: ReadonlyArray<unknown>,
  ctx: MandateNarrowsCtx = {},
): boolean {
  const parents = decodeAll(parentScopes, ctx.registry);
  return childScopes.length > 0 && childScopes.every((scope) => leastCovering(parents, scope, ctx) !== null);
}

/**
 * Render a registered scope as a plain-English sentence using its registry template.
 * Any optional params absent from the template are appended so nothing signed is hidden.
 */
export function describeMandateScope(scope: unknown, ctx: MandateNarrowsCtx = {}): string | null {
  const decoded = decodeRegisteredScope(scope, ctx.registry);
  if (decoded === null) return null;
  const named = new Set<string>();
  const sentence = decoded.entry.template.replace(/\{([a-z][a-z0-9_]*)\}/g, (_, key: string) => {
    named.add(key);
    return key === "version" && decoded.entry.role ? String(decoded.version) : (decoded.params.get(key) ?? "");
  });
  const rest = [...decoded.params].filter(([key]) => !named.has(key)).map(([key, value]) => `${key}=${value}`);
  return rest.length === 0 ? sentence : `${sentence} (${rest.join(", ")})`;
}

export const describeScope = describeMandateScope;
