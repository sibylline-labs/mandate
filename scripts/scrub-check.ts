/**
 * scrub-check.ts — verify the public repository tree and history contain no
 * private organization references, internal hosts, secret-store paths, personal
 * emails, private tracker/register labels, external commit SHAs, or leaked
 * token literals.
 *
 *   bun scripts/scrub-check.ts             scan the working tree
 *   bun scripts/scrub-check.ts --history   also scan every blob and commit message from HEAD
 */

import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";

const SELF = "scripts/scrub-check.ts";
const PATTERN_FILES = new Set([SELF]);
const CONTACT_FILES = new Set([
  "README.md",
  "CONTRIBUTING.md",
  "SECURITY.md",
  "packages/core/README.md",
  "packages/executor/README.md",
  "packages/mcp/README.md",
  "packages/payments/README.md",
  "packages/lab/README.md",
  "examples/executor-app/README.md",
]);
const LICENCE_FILES = new Set([
  "LICENSE",
  "packages/core/LICENSE",
  "packages/executor/LICENSE",
  "packages/mcp/LICENSE",
  "packages/payments/LICENSE",
  "packages/lab/LICENSE",
  "NOTICE",
]);
const PUBLIC_HOSTS = new Set(["api.sibylline.group", "docs.sibylline.group"]);
const CONTACT_ADDRESSES = new Set(["security@sibylline.group", "support@sibylline.group"]);
/** Public specification commits that `packages/lab` cites: AP2 v0.2.0 and Verifiable Intent v0.1.0. */
const CITED_SPEC_SHAS = ["b4587ac1d055888a73b4b21750973cffba961793", "1dc3d4189512041fb3d0f8348fe100dfe25ced91"];
const SKIP = new Set(["bun.lock", "examples/cloudflare-alchemy/bun.lock"]);

const EXAMPLE_DOMAIN = /(^|\.)(example\.(com|org|net)|example|test|invalid|localhost)$/i;
const STANDARD_PREFIXES = new Set(["ABC", "RFC", "UTF", "SHA", "ISO", "CVE", "CWE", "EIP", "ERC", "DER", "JWS", "JWK", "JWT", "CLI", "API", "URL", "URI", "MIT"]);

export type KnownShas = ReadonlySet<string>;

type Rule = {
  id: string;
  re: RegExp;
  skipVectors?: boolean;
  allow?: (match: RegExpExecArray, path: string, line: string, known: KnownShas) => boolean;
};

const RULES: Rule[] = [
  {
    id: "private-org",
    re: /sibylline/gi,
    allow: (m, path, line) => {
      const rest = line.slice(m.index + m[0].length);
      if (/^-labs\b/i.test(rest)) return true;
      if (/^-labs\w/i.test(rest)) return path === "";
      if (/^\.group\b/i.test(rest)) {
        const host = /[\w.-]*$/.exec(line.slice(0, m.index))![0] + m[0] + ".group";
        return CONTACT_FILES.has(path) || PUBLIC_HOSTS.has(host.toLowerCase());
      }
      if (/^ labs\b/i.test(rest)) return LICENCE_FILES.has(path) || CONTACT_FILES.has(path);
      return false;
    },
  },
  { id: "tracker-workspace", re: /linear\.app\//gi },
  { id: "internal-host", re: /\.svc\.cluster\.local|workers\.dev|\.run\.app\b|\.cloudfunctions\.net|\.appspot\.com/gi },
  { id: "bucket-path", re: /\b(gs|s3):\/\//gi },
  {
    id: "secret-store-path",
    re: /projects\/[^/\s]+\/secrets|secretmanager\.googleapis|gcloud secrets|keyRings\/|cryptoKeys\/|vault:\/\/|secret\/data\//gi,
  },
  {
    id: "email",
    re: /[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\b/g,
    allow: (m, path) => {
      const [whole, domain] = m;
      if (whole.startsWith("git@")) return true;
      if (EXAMPLE_DOMAIN.test(domain!)) return true;
      return CONTACT_ADDRESSES.has(whole.toLowerCase()) && CONTACT_FILES.has(path);
    },
  },
  {
    id: "tracker-label",
    re: /\b([A-Z]{2,6})-\d+\b/g,
    allow: (m) => STANDARD_PREFIXES.has(m[1]!),
  },
  { id: "requirements-label", re: /\bPRD-[A-Z0-9]/g },
  { id: "register-label", re: /\b[DRFM]\d{1,2}[a-z]?\b|\bDecision [A-Z]\b|\bClaim \d+\b/g },
  { id: "review-round", re: /\bround-\d\b/gi },
  { id: "private-pr", re: /\bPR #\d+/g },
  { id: "private-plan", re: /\bthoughts\/|\bdispatch prompt|\btask handoff/gi },
  {
    id: "private-sha",
    re: /(?<![-0-9A-Za-z])(?=[0-9a-f]*[a-f])(?=[0-9a-f]*[0-9])(?:[0-9a-f]{40}|[0-9a-f]{7,12})(?![-0-9A-Za-z])/g,
    skipVectors: true,
    allow: (m, _path, _line, known) => {
      const sha = m[0];
      for (const k of known) if (k.startsWith(sha)) return true;
      return false;
    },
  },
  {
    id: "token-shaped",
    skipVectors: true,
    re: new RegExp(
      [
        String.raw`\bgh[pousr]_[A-Za-z0-9]{36,}`,
        String.raw`\bgithub_pat_[A-Za-z0-9_]{22,}`,
        String.raw`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`,
        String.raw`aws_secret_access_key\W{1,4}[A-Za-z0-9/+]{40}\b`,
        String.raw`\bxox[baprs]-[0-9A-Za-z-]{10,}`,
        String.raw`\b[sr]k_(?:live|test)_[0-9A-Za-z]{10,}`,
        String.raw`\bsk-[A-Za-z0-9_-]{20,}`,
        String.raw`\bAIza[0-9A-Za-z_-]{35}`,
        String.raw`\beyJ[A-Za-z0-9_-]{10,}`,
        String.raw`-----BEGIN [A-Z ]*PRIVATE KEY-----`,
      ].join("|"),
      "g",
    ),
  },
];

export type Hit = { where: string; rule: string; text: string };

export function scan(path: string, text: string, known: KnownShas, where = path): Hit[] {
  if (PATTERN_FILES.has(path)) return [];
  const isVector = path.startsWith("vectors/") && path.endsWith(".json");
  const hits: Hit[] = [];
  text.split("\n").forEach((line, i) => {
    const at = `${where}:${i + 1}`;
    for (const rule of RULES) {
      if (isVector && rule.skipVectors) continue;
      for (const m of line.matchAll(rule.re)) {
        if (!rule.allow?.(m as RegExpExecArray, path, line, known)) {
          hits.push({ where: at, rule: rule.id, text: line.trim() });
        }
      }
    }
  });
  return hits;
}

function git(...args: string[]): string {
  const r = spawnSync("git", args, { encoding: "utf8", maxBuffer: 1 << 30 });
  if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
  return r.stdout;
}

function knownShas(): Set<string> {
  const known = new Set([...CITED_SPEC_SHAS, ...git("rev-list", "HEAD").split("\n").filter(Boolean)]);
  const dir = ".github/workflows";
  if (existsSync(dir)) {
    for (const f of readdirSync(dir)) {
      for (const m of readFileSync(join(dir, f), "utf8").matchAll(/\buses:\s*\S+@([0-9a-f]{40})\b/g)) {
        known.add(m[1]!);
      }
    }
  }
  return known;
}

const isText = (buf: Buffer) => !buf.subarray(0, 8000).includes(0);

function scanTree(known: KnownShas): Hit[] {
  return git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
    .split("\0")
    .filter((p) => p && !SKIP.has(p) && lstatSync(p, { throwIfNoEntry: false })?.isFile())
    .flatMap((p) => {
      const buf = readFileSync(p);
      return isText(buf) ? scan(p, buf.toString("utf8"), known) : [];
    });
}

function scanHistory(known: KnownShas): Hit[] {
  const hits: Hit[] = [];
  const seen = new Set<string>();
  for (const row of git("rev-list", "--objects", "HEAD").split("\n")) {
    const [sha, path] = row.split(" ");
    if (!sha || !path || seen.has(sha) || SKIP.has(path)) continue;
    seen.add(sha);
    if (git("cat-file", "-t", sha).trim() !== "blob") continue;
    const text = git("cat-file", "-p", sha);
    if (!text.includes("\0")) hits.push(...scan(path, text, known, `${sha.slice(0, 10)}:${path}`));
  }
  for (const commit of git("rev-list", "HEAD").split("\n").filter(Boolean)) {
    hits.push(...scan("", git("log", "-1", "--format=%B", commit), known, `commit ${commit.slice(0, 10)}`));
  }
  return hits;
}

function main(): number {
  const { values } = parseArgs({
    args: Bun.argv.slice(2),
    options: { history: { type: "boolean", default: false } },
    strict: true,
  });
  if (values.history && git("rev-parse", "--is-shallow-repository").trim() === "true") {
    console.error("scrub-check: shallow clone cannot verify history; fetch full history");
    return 2;
  }
  const known = knownShas();
  const hits = values.history ? [...scanTree(known), ...scanHistory(known)] : scanTree(known);
  for (const h of hits) console.log(`${h.where}: [${h.rule}] ${h.text}`);
  console.error(hits.length ? `scrub-check: ${hits.length} hit(s)` : "scrub-check: clean");
  return hits.length ? 1 : 0;
}

if (import.meta.main) process.exit(main());
