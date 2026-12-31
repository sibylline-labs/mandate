/**
 * Random scopes as structured values, with an independent definition of "covers".
 * The library decides from literals. This model never looks at one.
 */

import {
  checkMandateRegistry,
  MANDATE_REGISTRY,
  type MandateParamSpec,
  type MandateRegistry,
  type MandateRegistryEntry,
} from "../../../packages/core/dist/index.js";
import { PAYMENT_MANDATE_REGISTRY } from "../../../packages/payments/dist/index.js";
import type { Rng } from "./prng.js";

const verb = (fields: Pick<MandateRegistryEntry, "params" | "template"> & Partial<MandateRegistryEntry>): MandateRegistryEntry => ({
  role_eligible: false, enforcement_locus: "server", move_grace: null, internal: false, defaults: {}, ...fields,
});

/** Every shipped verb, plus verbs that put all param types, optional and required, side by side. */
export const FUZZ_REGISTRY: MandateRegistry = {
  ...MANDATE_REGISTRY,
  ...PAYMENT_MANDATE_REGISTRY,
  "fuzz:all": verb({
    params: {
      n: { type: "int", required: false, min: 0, max: 20 },
      t: { type: "timestamp", required: false },
      s: { type: "set", required: false },
      l: { type: "level", required: false, values: ["read", "write", "admin"] },
      e: { type: "enum", required: false, values: ["a", "b", "c"] },
      r: { type: "ref", required: false },
    },
    template: "Do everything",
  }),
  "fuzz:either": verb({
    params: { a: { type: "int", required: false, min: 0, max: 3 }, b: { type: "enum", required: false }, c: { type: "level", required: true, values: ["x", "y"] } },
    exactly_one_of: [["a", "b"]],
    template: "Pick one at {c}",
  }),
};
const problems = checkMandateRegistry(FUZZ_REGISTRY);
if (problems.length > 0) throw new Error(problems.join("\n"));

type Value =
  | { readonly t: "int"; readonly n: number }
  | { readonly t: "interval"; readonly from: number; readonly to: number }
  | { readonly t: "set"; readonly items: ReadonlyArray<string> }
  | { readonly t: "level"; readonly rank: number; readonly name: string }
  | { readonly t: "enum"; readonly name: string }
  | { readonly t: "ref"; readonly provider: string; readonly path: ReadonlyArray<string> };

export interface ModelScope {
  readonly legacy: boolean;
  readonly verb: string;
  readonly version: number | null;
  readonly params: Readonly<Record<string, Value>>;
}

/** Tiny vocabularies, so unrelated scopes are often comparable. Segments are prefixes of each other on purpose. */
const SEGMENTS = ["a", "ab", "a-b", "b", "a.b"];
const TOKENS = ["a", "ab", "b", "B", "a_b", "0"];
const DAY = 86_400_000;
const EPOCH = Date.UTC(2028, 1, 27);
const iso = (day: number): string => new Date(EPOCH + day * DAY).toISOString().replace(".000Z", "Z");

const clampInt = (rng: Rng, spec: Extract<MandateParamSpec, { type: "int" }>): number =>
  rng.chance(0.1) ? rng.pick([spec.min, spec.max]) : Math.min(spec.max, spec.min + rng.int(0, 6));

function randomRef(rng: Rng): Value {
  const provider = rng.pick(["path", "url", "github"]);
  const path = Array.from({ length: provider === "github" ? rng.int(1, 2) : rng.int(1, 4) }, () => rng.pick(SEGMENTS));
  return { t: "ref", provider, path: provider === "url" ? [rng.pick(["a.test", "a.test:80", "b.a.test"]), ...path.slice(1)] : path };
}

function randomValue(rng: Rng, spec: MandateParamSpec): Value {
  switch (spec.type) {
    case "int":
      return { t: "int", n: clampInt(rng, spec) };
    case "timestamp": {
      const from = rng.int(0, 5);
      return { t: "interval", from, to: from + rng.int(1, 5) };
    }
    case "set":
      return { t: "set", items: rng.subset(spec.values ?? TOKENS) };
    case "level": {
      const rank = rng.int(0, spec.values.length - 1);
      return { t: "level", rank, name: spec.values[rank]! };
    }
    case "enum":
      return { t: "enum", name: rng.pick(spec.values ?? TOKENS) };
    default:
      return randomRef(rng);
  }
}

export function randomScope(rng: Rng, verbs: ReadonlyArray<string>): ModelScope {
  const name = rng.pick(verbs);
  const entry = FUZZ_REGISTRY[name]!;
  const exclusive = (entry.exactly_one_of ?? []).map((group) => ({ group, keep: rng.pick(group) }));
  const params: Record<string, Value> = {};
  for (const [key, spec] of Object.entries(entry.params)) {
    const rule = exclusive.find(({ group }) => group.includes(key));
    if (rule === undefined ? spec.required || rng.chance(0.5) : rule.keep === key) params[key] = randomValue(rng, spec);
  }
  return { legacy: rng.chance(0.2), verb: name, version: entry.role ? rng.int(1, 3) : null, params };
}

/** A scope that `parent` must cover: every step tightens one param or adds an optional one. */
export function narrowScope(rng: Rng, parent: ModelScope): ModelScope {
  const entry = FUZZ_REGISTRY[parent.verb]!;
  if (entry.role && rng.chance(0.5)) {
    const granted = entry.role.versions[String(parent.version)]!;
    const child = randomScope(rng, granted.filter((v) => FUZZ_REGISTRY[v] !== undefined));
    return { ...child, params: { ...child.params, work_ref: deeper(rng, parent.params.work_ref!) } };
  }
  const params: Record<string, Value> = { ...parent.params };
  for (const [key, spec] of Object.entries(entry.params)) {
    const value = params[key];
    if (value !== undefined) params[key] = deeper(rng, value, spec);
    else if (!(entry.exactly_one_of ?? []).some((g) => g.includes(key)) && rng.chance(0.3)) params[key] = randomValue(rng, spec);
  }
  return { ...parent, legacy: rng.chance(0.2), version: parent.version === null ? null : rng.int(1, parent.version), params };
}

function deeper(rng: Rng, value: Value, spec?: MandateParamSpec): Value {
  if (rng.chance(0.4)) return value;
  switch (value.t) {
    case "int":
      return { t: "int", n: Math.max(spec?.type === "int" ? spec.min : 0, value.n - rng.int(0, 3)) };
    case "interval": {
      const from = rng.int(value.from, value.to - 1);
      return { t: "interval", from, to: rng.int(from + 1, value.to) };
    }
    case "set":
      return { t: "set", items: rng.subset(value.items) };
    case "level": {
      const rank = rng.int(0, value.rank);
      return { t: "level", rank, name: spec?.type === "level" ? spec.values[rank]! : value.name };
    }
    case "ref":
      return value.provider === "github" && value.path.length >= 2 ? value : { ...value, path: [...value.path, rng.pick(SEGMENTS)] };
    default:
      return value;
  }
}

function printValue(v: Value): string {
  switch (v.t) {
    case "int":
      return String(v.n);
    case "interval":
      return `${iso(v.from)}/${iso(v.to)}`;
    case "set":
      return v.items.join(",");
    case "ref":
      return `${v.provider}:${v.path.join("/")}`;
    default:
      return v.name;
  }
}

/** The canonical literal, written without the library's printer. */
export function literal(s: ModelScope): string {
  const query = Object.keys(s.params).sort().map((k) => `${k}=${printValue(s.params[k]!)}`).join("&");
  return `${s.legacy ? "sr:us:mandate" : "mandate"}:${s.verb}${s.version === null ? "" : `@${s.version}`}${query === "" ? "" : `?${query}`}`;
}

function valueCovers(p: Value, c: Value): boolean {
  if (p.t === "int" && c.t === "int") return c.n <= p.n;
  if (p.t === "interval" && c.t === "interval") return c.from >= p.from && c.to <= p.to;
  if (p.t === "set" && c.t === "set") return c.items.every((i) => p.items.includes(i));
  if (p.t === "level" && c.t === "level") return c.rank <= p.rank;
  if (p.t === "enum" && c.t === "enum") return c.name === p.name;
  if (p.t === "ref" && c.t === "ref") return p.provider === c.provider && p.path.every((seg, i) => c.path[i] === seg);
  return false;
}

/** Whether `p` alone grants all of `c`. */
export function modelCovers(p: ModelScope, c: ModelScope): boolean {
  const role = FUZZ_REGISTRY[p.verb]!.role;
  if (role !== undefined) {
    const [pr, cr] = [p.params.work_ref!, c.params.work_ref];
    if (cr === undefined || !valueCovers(pr, cr)) return false;
    return c.version !== null ? c.verb === p.verb && c.version <= p.version! : role.versions[String(p.version)]!.includes(c.verb);
  }
  if (p.verb !== c.verb) return false;
  return Object.entries(p.params).every(([k, bound]) => c.params[k] !== undefined && valueCovers(bound, c.params[k]!));
}
