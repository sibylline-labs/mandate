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

const GITHUB_SEG = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const GITHUB_NUM = /^[1-9][0-9]{0,8}$/;
const HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*(?::[0-9]{1,5})?$/;
const PATH_SEG_RE = /^[A-Za-z0-9._-]+$/;
const CUSTOM_RE = /^([a-z][a-z0-9_-]{0,31}):([A-Za-z0-9._:/-]+)$/;

function safeSegments(raw: string): ReadonlyArray<string> | null {
  if (raw.length === 0 || raw.startsWith("/") || raw.endsWith("/")) return null;
  const parts = raw.split("/");
  for (const part of parts) {
    if (part.length === 0 || part === "." || part === ".." || !PATH_SEG_RE.test(part)) return null;
  }
  return parts;
}

function parseGithubRef(literal: string, body: string): MandateRef | null {
  const parts = safeSegments(body);
  if (parts === null) return null;
  if (parts.length === 1 && GITHUB_SEG.test(parts[0]!)) {
    return { literal, provider: "github", kind: "owner", id: parts[0]!, segments: parts };
  }
  if (parts.length === 2 && GITHUB_SEG.test(parts[0]!) && GITHUB_SEG.test(parts[1]!)) {
    return { literal, provider: "github", kind: "repo", id: body, segments: parts };
  }
  if (
    parts.length === 4 &&
    GITHUB_SEG.test(parts[0]!) &&
    GITHUB_SEG.test(parts[1]!) &&
    ((parts[2] === "pull" && GITHUB_NUM.test(parts[3]!)) ||
      (parts[2] === "issues" && GITHUB_NUM.test(parts[3]!)) ||
      (parts[2] === "ref" && GITHUB_SEG.test(parts[3]!)))
  ) {
    return { literal, provider: "github", kind: "resource", id: body, segments: parts };
  }
  return null;
}

function parseUrlRef(literal: string, body: string): MandateRef | null {
  const slash = body.indexOf("/");
  const host = slash === -1 ? body : body.slice(0, slash);
  if (!HOST_RE.test(host)) return null;
  if (slash === -1) return { literal, provider: "url", kind: "prefix", id: host, segments: [host] };
  const rest = safeSegments(body.slice(slash + 1));
  if (rest === null) return null;
  return { literal, provider: "url", kind: "prefix", id: body, segments: [host, ...rest] };
}

function parsePathRef(literal: string, body: string): MandateRef | null {
  const parts = safeSegments(body);
  if (parts === null) return null;
  return { literal, provider: "path", kind: "prefix", id: body, segments: parts };
}

/** Parse any supported provider-prefixed reference, or `null` when invalid. */
export function parseRef(raw: unknown): MandateRef | null {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 256 || holdsMandateBearer(raw)) return null;

  if (raw.startsWith("linear:")) {
    const m = LINEAR_RE.exec(raw);
    if (m === null) return null;
    const [, container, slug, key] = m;
    if (key !== undefined) return { literal: raw, provider: "linear", kind: "item", id: key };
    return { literal: raw, provider: "linear", kind: container as "initiative" | "project", id: slug! };
  }
  if (raw.startsWith("github:")) return parseGithubRef(raw, raw.slice("github:".length));
  if (raw.startsWith("url:")) return parseUrlRef(raw, raw.slice("url:".length));
  if (raw.startsWith("path:")) return parsePathRef(raw, raw.slice("path:".length));

  const custom = CUSTOM_RE.exec(raw);
  if (custom === null) return null;
  const [, provider, id] = custom as unknown as [string, string, string];
  if (id.split("/").some((seg) => seg === "." || seg === "..")) return null;
  return { literal: raw, provider, kind: "custom", id };
}

function segmentPrefixContains(parent: ReadonlyArray<string>, child: ReadonlyArray<string>): boolean {
  if (parent.length > child.length) return false;
  for (let i = 0; i < parent.length; i++) {
    if (parent[i] !== child[i]) return false;
  }
  return true;
}

/** Return `true` when `child` lies inside `parent` under provider rules or `oracle`. */
export function refContains(parent: unknown, child: unknown, oracle?: MandateRefOracle): boolean {
  const p = parseRef(parent);
  const c = parseRef(child);
  if (p === null || c === null || p.provider !== c.provider) return false;
  if (p.literal === c.literal) return true;

  if (p.provider === "linear") {
    const pRank = LINEAR_RANK[p.kind as MandateLinearRefKind];
    const cRank = LINEAR_RANK[c.kind as MandateLinearRefKind];
    if (pRank < cRank) return false;
    if (p.kind === c.kind && p.kind !== "item") return false;
    return oracle?.(p, c) === true;
  }

  if (p.segments !== undefined && c.segments !== undefined) {
    if (segmentPrefixContains(p.segments, c.segments)) return true;
  }

  return oracle?.(p, c) === true;
}

export const parseWorkRef = parseRef;
export const workRefContains = refContains;
