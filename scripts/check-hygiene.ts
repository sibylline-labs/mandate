/**
 * check-hygiene.ts — structural repository hygiene gate:
 *  1. packages/core/package.json declares zero runtime dependencies (`dependencies: {}`).
 *  2. Every source file under packages/core/src/ is <= 300 lines.
 *  3. packages/core/src/ contains only the index.ts barrel at top level (code lives in core/, testing/, cli/).
 *  4. Required documentation files exist (README.md, CONTRIBUTING.md, SECURITY.md, CLAUDE.md, AGENTS.md, docs/*).
 *  5. Every exported error code in packages/core/src/core/errors/codes.ts has a `### <code>` heading in docs/ERRORS.md.
 */

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const MAX_LOC = 300;
const SRC_ROOT = "packages/core/src";
const ALLOWED_TOP_ENTRIES = new Set(["index.ts", "core", "testing", "cli"]);
const REQUIRED_DOCS = [
  "README.md",
  "CONTRIBUTING.md",
  "SECURITY.md",
  "LICENSE",
  "CLAUDE.md",
  "AGENTS.md",
  "packages/core/README.md",
  "packages/core/LICENSE",
  "docs/README.md",
  "docs/ARCHITECTURE.md",
  "docs/ERRORS.md",
  "docs/dev/LAYOUT.md",
];

function walkTs(dir: string): string[] {
  if (!existsSync(dir)) return [];
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) out.push(...walkTs(full));
    else if (entry.endsWith(".ts")) out.push(full);
  }
  return out;
}

const failures: string[] = [];

// 1. Zero runtime dependencies in packages/core/package.json
const corePkg = JSON.parse(readFileSync("packages/core/package.json", "utf8")) as { dependencies?: Record<string, string> };
if (
  corePkg.dependencies === undefined ||
  typeof corePkg.dependencies !== "object" ||
  Object.keys(corePkg.dependencies).length !== 0
) {
  failures.push(`packages/core/package.json must declare "dependencies": {}, got ${JSON.stringify(corePkg.dependencies)}`);
}

// 2 & 3. Plane layout & LOC ceiling
if (existsSync(SRC_ROOT)) {
  for (const entry of readdirSync(SRC_ROOT)) {
    if (!ALLOWED_TOP_ENTRIES.has(entry)) {
      failures.push(`${SRC_ROOT}/${entry}: unexpected top-level entry; organize code under core/, testing/, or cli/`);
    }
  }
  for (const file of walkTs(SRC_ROOT)) {
    const lines = readFileSync(file, "utf8").split("\n").length;
    if (lines > MAX_LOC) {
      failures.push(`${relative(".", file)}: ${lines} lines exceeds ${MAX_LOC}-line ceiling`);
    }
  }
}

// 4. Required docs exist
for (const doc of REQUIRED_DOCS) {
  if (!existsSync(doc)) failures.push(`Missing required documentation file: ${doc}`);
}

// 5. Error code documentation parity
const codesPath = join(SRC_ROOT, "core/errors/codes.ts");
if (existsSync(codesPath) && existsSync("docs/ERRORS.md")) {
  const codesSrc = readFileSync(codesPath, "utf8");
  const errorsDoc = readFileSync("docs/ERRORS.md", "utf8");
  const headings = new Set([...errorsDoc.matchAll(/^### `([a-z0-9_]+)`/gm)].map((m) => m[1]!));
  const arrayBlocks = [...codesSrc.matchAll(/export const [A-Z0-9_]+ = \[([\s\S]*?)\] as const;/g)];
  for (const block of arrayBlocks) {
    for (const match of block[1]!.matchAll(/"([a-z0-9_]+)"/g)) {
      const code = match[1]!;
      if (!headings.has(code)) {
        failures.push(`docs/ERRORS.md is missing heading "### \`${code}\`" for error code in ${codesPath}`);
      }
    }
  }
}

if (failures.length > 0) {
  for (const f of failures) console.error(`FAIL  ${f}`);
  process.exit(1);
}

console.log("hygiene: clean");
