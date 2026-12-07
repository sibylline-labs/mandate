/**
 * Shape and static invariant validator for Mandate verb registries.
 *
 * Each verb maps `domain:action` to its typed parameter specifications,
 * role policy, enforcement locus, and plain-language ceremony template.
 */

export const MANDATE_ENFORCEMENT_LOCI = ["server", "ci_ruleset", "client_hook"] as const;
export type MandateEnforcementLocus = (typeof MANDATE_ENFORCEMENT_LOCI)[number];

export type MandateParamSpec =
  | { readonly type: "int"; readonly required: boolean; readonly min: number; readonly max: number }
  | { readonly type: "timestamp"; readonly required: boolean }
  | { readonly type: "set"; readonly required: boolean; readonly values?: ReadonlyArray<string> }
  | { readonly type: "ref"; readonly required: boolean }
  | { readonly type: "work_ref"; readonly required: boolean }
  | { readonly type: "enum"; readonly required: boolean; readonly values?: ReadonlyArray<string> }
  | { readonly type: "level"; readonly required: boolean; readonly values: ReadonlyArray<string> };

export type MandateParamType = MandateParamSpec["type"];

export interface MandateVerbDefaults {
  readonly exp_seconds?: number;
  readonly max_depth?: number;
  readonly max_uses?: number;
}

export interface MandateRoleSpec {
  readonly versions: Readonly<Record<string, ReadonlyArray<string>>>;
}

export interface MandateRegistryEntry {
  readonly params: Readonly<Record<string, MandateParamSpec>>;
  readonly exactly_one_of?: ReadonlyArray<ReadonlyArray<string>>;
  readonly role_eligible: boolean;
  /** When `true`, scopes naming this verb require `max_depth === 0` and zero delegation links. */
  readonly direct_root_only?: boolean;
  readonly enforcement_locus: MandateEnforcementLocus;
  readonly move_grace: number | null;
  readonly internal: boolean;
  readonly defaults: MandateVerbDefaults;
  readonly template: string;
  readonly role?: MandateRoleSpec;
}

export type MandateRegistry = Readonly<Record<string, MandateRegistryEntry>>;

const VERB_RE = /^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$/;
const KEY_RE = /^[a-z][a-z0-9_]*$/;
const PLACEHOLDER_RE = /\{([a-z][a-z0-9_]*)\}/g;

const unique = (xs: ReadonlyArray<string>): boolean => new Set(xs).size === xs.length;

/** Return `true` when `spec` is a `ref` or compatibility `work_ref` parameter. */
export function isRefParamSpec(spec: MandateParamSpec | undefined): boolean {
  return spec !== undefined && (spec.type === "ref" || spec.type === "work_ref");
}

function roleProblems(verb: string, entry: MandateRegistryEntry, registry: MandateRegistry): Array<string> {
  const out: Array<string> = [];
  const keys = Object.keys(entry.params);
  const workRef = entry.params["work_ref"];
  if (keys.length !== 1 || !isRefParamSpec(workRef) || !workRef!.required) {
    out.push(`${verb}: a role takes exactly a required work_ref`);
  }
  const versions = entry.role!.versions;
  const numbers = Object.keys(versions);
  if (numbers.length === 0 || numbers.some((n, i) => n !== String(i + 1))) {
    out.push(`${verb}: versions are not 1..N`);
  }
  let previous: ReadonlyArray<string> = [];
  for (const n of numbers) {
    const granted = versions[n]!;
    if (!previous.every((v) => granted.includes(v))) {
      out.push(`${verb}@${n}: drops a verb of @${Number(n) - 1} (not monotone)`);
    }
    for (const v of granted) {
      const target = Object.hasOwn(registry, v) ? registry[v] : undefined;
      const ok =
        target !== undefined &&
        !target.role &&
        !target.direct_root_only &&
        target.role_eligible &&
        isRefParamSpec(target.params["work_ref"]);
      if (!ok) {
        out.push(`${verb}@${n}: ${v} is not a registered, role-eligible verb with a work_ref`);
      }
    }
    previous = granted;
  }
  return out;
}

function entryProblems(verb: string, entry: MandateRegistryEntry, registry: MandateRegistry): Array<string> {
  const out: Array<string> = [];
  const params = Object.entries(entry.params);
  if (!VERB_RE.test(verb)) out.push(`${verb}: not a domain:action verb`);

  for (const [key, spec] of params) {
    if (!KEY_RE.test(key)) out.push(`${verb}.${key}: not a scope param key`);
    if (
      spec.type === "int" &&
      !(Number.isSafeInteger(spec.min) && Number.isSafeInteger(spec.max) && spec.min >= 0 && spec.min <= spec.max)
    ) {
      out.push(`${verb}.${key}: invalid int bounds`);
    }
    if ("values" in spec && spec.values !== undefined && (spec.values.length === 0 || !unique(spec.values))) {
      out.push(`${verb}.${key}: values empty or repeated`);
    }
  }

  const placeholders = [...entry.template.matchAll(PLACEHOLDER_RE)].map((m) => m[1]!);
  for (const name of placeholders) {
    if (!Object.hasOwn(entry.params, name) && !(name === "version" && entry.role)) {
      out.push(`${verb}: template names undeclared {${name}}`);
    }
  }
  if (entry.role && !placeholders.includes("version")) out.push(`${verb}: a role's template omits {version}`);
  for (const [key, spec] of params) {
    if (spec.required && !placeholders.includes(key)) out.push(`${verb}: template omits required {${key}}`);
  }

  for (const group of entry.exactly_one_of ?? []) {
    const optional = group.every((key) => Object.hasOwn(entry.params, key) && entry.params[key]!.required === false);
    if (group.length < 2 || !unique(group) || !optional) {
      out.push(`${verb}: exactly_one_of names a missing, repeated, or required param`);
    }
  }

  const workRef = entry.params["work_ref"];
  if (
    entry.move_grace !== null &&
    (!Number.isSafeInteger(entry.move_grace) || entry.move_grace <= 0 || !isRefParamSpec(workRef) || !workRef!.required)
  ) {
    out.push(`${verb}: move_grace needs a positive value and a required work_ref`);
  }
  if (!entry.internal && entry.enforcement_locus === "client_hook") {
    out.push(`${verb}: a public verb cannot declare client_hook enforcement`);
  }
  if (entry.direct_root_only && entry.role_eligible) {
    out.push(`${verb}: direct_root_only verb cannot be role_eligible`);
  }
  if (entry.role_eligible && !isRefParamSpec(workRef)) {
    out.push(`${verb}: role-eligible verb must declare a work_ref param`);
  }
  if (entry.role) out.push(...roleProblems(verb, entry, registry));
  return out;
}

/** Validate every structural invariant of a registry; returns an empty list when sound. */
export function checkMandateRegistry(registry: MandateRegistry): ReadonlyArray<string> {
  return Object.entries(registry).flatMap(([verb, entry]) => entryProblems(verb, entry, registry));
}
