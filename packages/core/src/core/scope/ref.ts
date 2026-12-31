/**
 * Pluggable reference lattice (`ref`, alias `work_ref`).
 *
 * Built-in provider grammars:
 *  - `linear:` (`linear:initiative/<slug>`, `linear:project/<slug>`, `linear:<TEAM>-<num>`)
 *  - `github:` (`github:<owner>`, `github:<owner>/<repo>`, `github:<owner>/<repo>/(pull|issues|ref)/<id>`)
 *  - `url:` (`url:<host>` or `url:<host>/<path-segments>` — segment-boundary prefix containment)
 *  - `path:` (`path:<seg>(/<seg>)*` — segment-boundary prefix containment, rejects `.` and `..`)
 *  - custom `<provider>:<id>` (equal literals contain; distinct literals consult pluggable oracle)
 *
 * Cross-provider containment always fails closed (`false`).
 */

import { holdsMandateBearer } from "../errors/index.js";

export type MandateLinearRefKind = "initiative" | "project" | "item";
export type MandateRefKind = MandateLinearRefKind | "owner" | "repo" | "resource" | "prefix" | "custom";

export interface MandateRef {
  readonly literal: string;
  readonly provider: string;
  readonly kind: MandateRefKind;
  readonly id: string;
  /** Normalized hierarchical segments for built-in hierarchical providers (`github:`, `url:`, `path:`). */
  readonly segments?: ReadonlyArray<string>;
}

/** Synchronous containment oracle for distinct refs of the same provider. */
export type MandateRefOracle = (parent: MandateRef, child: MandateRef) => boolean;

export type MandateWorkRefKind = MandateLinearRefKind;
export type MandateWorkRef = MandateRef;
export type MandateWorkRefOracle = MandateRefOracle;

const LINEAR_RE = /^linear:(?:(initiative|project)\/([a-z0-9][a-z0-9._-]{0,127})|([A-Z][A-Z0-9]{0,15}-[1-9][0-9]{0,8}))$/;
const LINEAR_RANK: Readonly<Record<MandateLinearRefKind, number>> = { item: 1, project: 2, initiative: 3 };

const GITHUB_SEG = "[A-Za-z0-9][A-Za-z0-9._-]{0,99}";
const GITHUB_RE = new RegExp(
  `^github:${GITHUB_SEG}(/${GITHUB_SEG}(/(?:(?:pull|issues)/[1-9][0-9]{0,8}|ref/${GITHUB_SEG}))?)?$`,
);

/** Non-empty segments joined by `/`, none of them `.` or `..`. */
const SEGMENT = String.raw`(?!\.\.?(?:/|$))[A-Za-z0-9._-]+`;
const SEGMENTS = `${SEGMENT}(?:/${SEGMENT})*`;
const HOST_LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const URL_RE = new RegExp(String.raw`^url:${HOST_LABEL}(?:\.${HOST_LABEL})*(?::[0-9]{1,5})?(?:/${SEGMENTS})?$`);
const PATH_RE = new RegExp(`^path:${SEGMENTS}$`);
const CUSTOM_RE = /^([a-z][a-z0-9_-]{0,31}):([A-Za-z0-9._:/-]+)$/;

/** A valid ref. Containment needs only the literal, so `segments` is built when a caller will read it. */
export type CheckedRef = Omit<MandateRef, "segments">;

/** Check a value that `parseScope` accepted, which has already ruled out a bearer credential. */
export function checkScopeRef(literal: string): CheckedRef | null {
  if (literal.length > 256) return null;
  if (literal.startsWith("linear:")) {
    const m = LINEAR_RE.exec(literal);
    if (m === null) return null;
    const [, container, slug, key] = m;
    if (key !== undefined) return { literal, provider: "linear", kind: "item", id: key };
    return { literal, provider: "linear", kind: container as "initiative" | "project", id: slug! };
  }
  if (literal.startsWith("github:")) {
    const m = GITHUB_RE.exec(literal);
    if (m === null) return null;
    const kind = m[2] !== undefined ? "resource" : m[1] !== undefined ? "repo" : "owner";
    return { literal, provider: "github", kind, id: literal.slice("github:".length) };
  }
  if (literal.startsWith("url:")) {
    return URL_RE.test(literal) ? { literal, provider: "url", kind: "prefix", id: literal.slice("url:".length) } : null;
  }
  if (literal.startsWith("path:")) {
    return PATH_RE.test(literal) ? { literal, provider: "path", kind: "prefix", id: literal.slice("path:".length) } : null;
  }

  const custom = CUSTOM_RE.exec(literal);
  if (custom === null) return null;
  const [, provider, id] = custom as unknown as [string, string, string];
  if (id.split("/").some((seg) => seg === "." || seg === "..")) return null;
  return { literal, provider, kind: "custom", id };
}

const isHierarchical = (ref: CheckedRef): boolean => ref.provider !== "linear" && ref.kind !== "custom";

const withSegments = (ref: CheckedRef): MandateRef =>
  isHierarchical(ref) ? { ...ref, segments: ref.id.split("/") } : ref;

/** Parse any supported provider-prefixed reference, or `null` when invalid. */
export function parseRef(raw: unknown): MandateRef | null {
  if (typeof raw !== "string" || holdsMandateBearer(raw)) return null;
  const ref = checkScopeRef(raw);
  return ref === null ? null : withSegments(ref);
}

/** Whether `child` is `parent` followed by at least one more segment. */
const extendsBySegment = (parent: string, child: string): boolean =>
  child[parent.length] === "/" && child.startsWith(parent);

/** `refContains` for checked refs, so a caller that compares many pairs checks each ref once. */
export function checkedRefContains(p: CheckedRef, c: CheckedRef, oracle?: MandateRefOracle): boolean {
  if (p.provider !== c.provider) return false;
  if (p.literal === c.literal) return true;

  if (p.provider === "linear") {
    const pRank = LINEAR_RANK[p.kind as MandateLinearRefKind];
    const cRank = LINEAR_RANK[c.kind as MandateLinearRefKind];
    if (pRank < cRank) return false;
    if (p.kind === c.kind && p.kind !== "item") return false;
  } else if (isHierarchical(p) && extendsBySegment(p.literal, c.literal)) {
    return true;
  }
  return oracle?.(withSegments(p), withSegments(c)) === true;
}

/** Return `true` when `child` lies inside `parent` under provider rules or `oracle`. */
export function refContains(parent: unknown, child: unknown, oracle?: MandateRefOracle): boolean {
  if (typeof parent !== "string" || typeof child !== "string") return false;
  // Without an oracle only an equal or longer literal can be contained, so most pairs need no parsing.
  if (oracle === undefined && parent !== child && !extendsBySegment(parent, child)) return false;
  const p = parseRef(parent);
  const c = parseRef(child);
  return p !== null && c !== null && checkedRefContains(p, c, oracle);
}

export const parseWorkRef = parseRef;
export const workRefContains = refContains;
