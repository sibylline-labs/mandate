/**
 * check-hygiene.ts — structural repository hygiene gate:
 *  1. Workspace packages (`packages/{core,executor,mcp,payments,lab}`) declare zero runtime dependencies (`dependencies: {}`).
 *  2. Every source file under the LOC_ROOTS directories (or LOC_ROOTS files) is <= 300 lines.
 *  3. `packages/core/src/` contains only the `index.ts` barrel at top level (`core/`, `testing/`, `cli/`).
 *  4. Required documentation files exist (root, package READMEs/LICENSEs, docs).
 *  5. Every exported error/denial code in `packages/{core,executor,mcp,payments,lab}` has a `### <code>` heading in `docs/ERRORS.md`.
 */

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const MAX_LOC = 300;
const ZERO_DEP_PACKAGES = ["packages/core", "packages/executor", "packages/mcp", "packages/payments", "packages/lab"];
const LOC_ROOTS = [
  "packages/core/src",
  "packages/executor/src",
  "packages/mcp/src",
  "packages/payments/src",
  "packages/lab/src",
  "examples/cloudflare-alchemy/alchemy.run.ts",
  "examples/cloudflare-alchemy/src",
  "examples/cloudflare-alchemy/scripts",
  "examples/cloudflare-alchemy/tests",
  "examples/edge-agent-auth",
  "examples/executor-app",
  "examples/executor-refunds",
  "examples/mandate-pay",
  "examples/mcp-gateway",
  "examples/git-commit-guard",
  "examples/payment-rails",
  "playground/src",
];
const CORE_SRC_ROOT = "packages/core/src";
const ALLOWED_CORE_TOP_ENTRIES = new Set(["index.ts", "core", "testing", "cli"]);
const REQUIRED_DOCS = [
  "README.md",
  "CONTRIBUTING.md",
  "SECURITY.md",
  "LICENSE",
  "CLAUDE.md",
  "AGENTS.md",
  "packages/core/README.md",
  "packages/core/LICENSE",
  "packages/executor/README.md",
  "packages/executor/LICENSE",
  "packages/mcp/README.md",
  "packages/mcp/LICENSE",
  "packages/payments/README.md",
  "packages/payments/LICENSE",
  "packages/lab/README.md",
  "packages/lab/LICENSE",
  "examples/cloudflare-alchemy/README.md",
  "examples/edge-agent-auth/README.md",
  "examples/executor-app/README.md",
  "examples/executor-refunds/README.md",
  "examples/mandate-pay/README.md",
  "examples/mcp-gateway/README.md",
  "examples/git-commit-guard/README.md",
  "examples/payment-rails/README.md",
  "playground/README.md",
  "docs/README.md",
  "docs/ARCHITECTURE.md",
  "docs/ERRORS.md",
  "docs/THREAT-MODEL.md",
  "docs/dev/LAYOUT.md",
  "docs/openapi/mandate-v1.yaml",
];
const ERROR_CODE_SOURCES = [
  "packages/core/src/core/errors/codes.ts",
  "packages/executor/src/types.ts",
  "packages/mcp/src/types.ts",
  "packages/payments/src/types.ts",
  "packages/lab/src/types.ts",
];

function walkSourceFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  if (statSync(dir).isFile()) return [dir];
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    if (entry === "node_modules" || entry === "dist") continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) out.push(...walkSourceFiles(full));
    else if (entry.endsWith(".ts") || entry.endsWith(".tsx") || entry.endsWith(".mjs")) out.push(full);
  }
  return out;
}

const failures: string[] = [];

// 1. Zero runtime dependencies in published workspace packages
for (const pkgDir of ZERO_DEP_PACKAGES) {
  const pkgPath = join(pkgDir, "package.json");
  if (!existsSync(pkgPath)) {
    failures.push(`Missing workspace package manifest: ${pkgPath}`);
    continue;
  }
  const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { dependencies?: Record<string, string> };
  if (
    pkg.dependencies === undefined ||
    typeof pkg.dependencies !== "object" ||
    Object.keys(pkg.dependencies).length !== 0
  ) {
    failures.push(`${pkgPath} must declare "dependencies": {}, got ${JSON.stringify(pkg.dependencies)}`);
  }
}

// 2 & 3. Plane layout & LOC ceiling
if (existsSync(CORE_SRC_ROOT)) {
  for (const entry of readdirSync(CORE_SRC_ROOT)) {
    if (!ALLOWED_CORE_TOP_ENTRIES.has(entry)) {
      failures.push(`${CORE_SRC_ROOT}/${entry}: unexpected top-level entry; organize code under core/, testing/, or cli/`);
    }
  }
}
for (const root of LOC_ROOTS) {
  for (const file of walkSourceFiles(root)) {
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

// 5. Error code documentation parity across core, executor, and mcp
if (existsSync("docs/ERRORS.md")) {
  const errorsDoc = readFileSync("docs/ERRORS.md", "utf8");
  const headings = new Set([...errorsDoc.matchAll(/^### `([a-z0-9_]+)`/gm)].map((m) => m[1]!));
  for (const codesPath of ERROR_CODE_SOURCES) {
    if (!existsSync(codesPath)) continue;
    const codesSrc = readFileSync(codesPath, "utf8");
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
}

if (failures.length > 0) {
  for (const f of failures) console.error(`FAIL  ${f}`);
  process.exit(1);
}

console.log("hygiene: clean");
