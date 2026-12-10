import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { cpSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";

interface ExampleSpec {
  readonly name: string;
  readonly dir: string;
  readonly packages: ReadonlyArray<"core" | "mcp" | "executor" | "payments">;
  readonly expectedMarkers: ReadonlyArray<string>;
}

const EXAMPLES: ReadonlyArray<ExampleSpec> = [
  {
    name: "executor-refunds",
    dir: "examples/executor-refunds",
    packages: ["core", "executor"],
    expectedMarkers: [
      "Widening attempt ($500 > $100) rejected: widened",
      "In-scope $18.50 USD refund -> approved",
      "Out-of-scope $75.00 USD refund -> not_covered",
      "Disallowed GBP currency refund -> not_covered",
      "1-byte tampered signature -> denied (code=invalid_signature, sign_url=null)",
      "Tier 2 online single-use spend -> granted",
      "Second spend on max_uses=1 handle -> exhausted",
      "Spend after instant revoke() -> revoked",
      "ALL EXECUTOR REFUNDS CHECKS PASSED.",
    ],
  },
  {
    name: "mcp-gateway",
    dir: "examples/mcp-gateway",
    packages: ["core", "mcp"],
    expectedMarkers: [
      "tools/list -> search_docs, issue_refund",
      "Unauthenticated issue_refund -> missing_mandate (upstreamCalls=0, sign_url emitted)",
      "Tier 1 proof via _meta.mandate ($15 USD) -> allowed (upstreamCalls=1)",
      "Tier 1 proof via X-Mandate-Proof ($20 USD) -> allowed (0 x-mandate* headers forwarded upstream)",
      "Out-of-scope $500 USD -> not_covered (upstreamCalls=2, sign_url emitted)",
      "1-byte tampered proof -> invalid_signature (sign_url=null, upstreamCalls=2)",
      "Tier 2 X-Mandate spend ($25 USD, max_uses=1) -> allowed (X-Mandate stripped upstream)",
      "Second spend on max_uses=1 handle -> exhausted (bearer redacted)",
      "ALL MCP GATEWAY CHECKS PASSED.",
    ],
  },
  {
    name: "git-commit-guard",
    dir: "examples/git-commit-guard",
    packages: ["core"],
    expectedMarkers: [
      "git push origin release without MANDATE_PROOF -> blocked (missing_mandate, remote=0 refs)",
      "mandate inspect root-proof.json -> Push commits to github:acme/payments",
      "mandate attenuate + mandate verify -> depth=1 child proof for branch=release",
      "git push origin release with child proof -> allowed (refs/heads/release landed)",
      "git push origin main with release-only proof -> blocked (not_covered)",
      "git push with 1-byte tampered proof -> blocked (invalid_signature)",
      "mandate exec pinned git rev-parse -> exit 0",
      "mandate exec substituted command (git status) -> blocked (not_covered)",
      "ALL GIT COMMIT GUARD CHECKS PASSED.",
    ],
  },
  {
    name: "edge-agent-auth",
    dir: "examples/edge-agent-auth",
    packages: ["core"],
    expectedMarkers: [
      "Authorized Agent Browser GET /v1/accounts -> 200 OK (depth=1, browser+http covered,",
      "Unsigned bot (no headers) -> 401 missing_proof",
      "Stolen proof without X-Mandate-Pop -> 401 missing_pop",
      "Stolen proof with attacker-signed PoP -> 401 pop_invalid_signature",
      "Replayed X-Mandate-Pop (same jti) -> 401 pop_replayed",
      "Replayed PoP on different path -> 401 pop_request_mismatch",
      "Out-of-scope write (POST /v1/transfers) -> 403 not_covered",
      "Out-of-scope path (GET /v1/admin/keys) -> 403 not_covered",
      "Tampered UV=0 WebAuthn assertion -> 401 user_verification_required",
      "ALL EDGE AGENT AUTH CHECKS PASSED.",
    ],
  },
  {
    name: "payment-rails",
    dir: "examples/payment-rails",
    packages: ["core", "payments"],
    expectedMarkers: [
      "Widened child attempt (2500 > 1500) -> widened",
      "Crossmint order intent created: oi_mock_1 (RS256 JWKS verified, Mandate digest in description)",
      "Draw 1 (Crossmint 600 GBP, X-Mandate-Pop) -> minted cred_mock_2",
      "Duplicate Idempotency-Key replay -> idempotency_conflict (0 duplicate upstream calls)",
      "Draw 2 (AgentCard 700 GBP, X-Mandate-Pop) -> issued card_mock_1",
      "Draw 3 (300 GBP exceeds remaining 200 GBP root cap) -> cap_exceeded (0 upstream calls)",
      "1-byte tampered child proof -> invalid_signature (0 upstream calls)",
      "Cascade revokeRoot() -> cancelled Crossmint oi_mock_1 & closed AgentCard card_mock_1",
      "Post-revoke sub-agent draw -> revoked (0 upstream calls)",
      "Tier 2 online Authority spend (900 USD) -> JWKS stamp verified",
      "ALL PAYMENT RAILS CHECKS PASSED.",
    ],
  },
];

const PACKAGE_NAMES: Record<"core" | "mcp" | "executor" | "payments", string> = {
  core: "@sibylline-labs/mandate",
  mcp: "@sibylline-labs/mandate-mcp",
  executor: "@sibylline-labs/mandate-executor",
  payments: "@sibylline-labs/mandate-payments",
};

function runOrThrow(cmd: string, args: ReadonlyArray<string>, cwd: string, env: NodeJS.ProcessEnv): {
  readonly stdout: string;
  readonly stderr: string;
} {
  const res = spawnSync(cmd, args, { cwd, env, encoding: "utf8" });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(
      `Command failed (${res.status}): ${cmd} ${args.join(" ")}\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`,
    );
  }
  return { stdout: res.stdout, stderr: res.stderr };
}

describe("clean-room npm-pack tarball examples", () => {
  // admits: boundary-io: packs core, executor, mcp, and payments into real npm tarballs, installs them offline into isolated consumer copies with zero workspace symlinks, and executes all 5 standalone examples verbatim via Node >= 20, Fetch edge guard, payment-rail mocks, loopback HTTP, real git pre-push hooks, and the installed mandate CLI binary.
  test("all 5 standalone examples install offline from npm-pack tarballs and pass verbatim", () => {
    const repoRoot = process.cwd();
    const scratchBase = join(repoRoot, "data/scratch");
    mkdirSync(scratchBase, { recursive: true });
    const root = mkdtempSync(join(scratchBase, "clean-room-"));

    try {
      const packDir = join(root, "pack");
      const demoWorkDir = join(root, "work");
      mkdirSync(packDir, { recursive: true });
      mkdirSync(demoWorkDir, { recursive: true });

      const cleanEnv: NodeJS.ProcessEnv = { ...process.env, MANDATE_DEMO_DIR: demoWorkDir };
      delete cleanEnv.NODE_PATH;

      // 1. Pack all 4 workspace packages into real .tgz tarballs
      const tarballs: Record<"core" | "mcp" | "executor" | "payments", string> = {
        core: "",
        mcp: "",
        executor: "",
        payments: "",
      };
      for (const key of ["core", "mcp", "executor", "payments"] as const) {
        const packed = runOrThrow(
          "npm",
          ["pack", "--ignore-scripts", "--silent", "--pack-destination", packDir],
          join(repoRoot, "packages", key),
          cleanEnv,
        );
        tarballs[key] = join(packDir, packed.stdout.trim());
      }

      // 2. Copy each example verbatim, install strictly from the packed tarballs offline, and run `npm start`
      for (const spec of EXAMPLES) {
        const dst = join(root, spec.name);
        cpSync(join(repoRoot, spec.dir), dst, {
          recursive: true,
          filter: (srcPath) => !srcPath.endsWith("/node_modules") && !srcPath.endsWith("\\node_modules"),
        });

        const pkgJson = JSON.parse(readFileSync(join(dst, "package.json"), "utf8")) as {
          dependencies?: Record<string, string>;
        };
        const declaredDeps = Object.keys(pkgJson.dependencies ?? {}).sort();
        const expectedDeps = spec.packages.map((k) => PACKAGE_NAMES[k]).sort();
        expect(declaredDeps).toEqual(expectedDeps);

        const installTarballs = spec.packages.map((k) => tarballs[k]);
        runOrThrow(
          "npm",
          ["install", "--ignore-scripts", "--offline", "--no-audit", "--no-fund", "--no-save", ...installTarballs],
          dst,
          cleanEnv,
        );

        // Confirm zero workspace symlinks
        for (const key of spec.packages) {
          const pkgInstallPath = join(dst, "node_modules", ...PACKAGE_NAMES[key].split("/"));
          const st = lstatSync(pkgInstallPath);
          expect(st.isDirectory()).toBe(true);
          expect(st.isSymbolicLink()).toBe(false);
        }

        // Execute the example verbatim using its declared `npm start` script
        const run = runOrThrow("npm", ["start", "--silent"], dst, cleanEnv);
        const combined = `${run.stdout}\n${run.stderr}`;

        for (const marker of spec.expectedMarkers) {
          expect(run.stdout).toContain(marker);
        }
        // Verify zero bearer handle leakage in example output
        expect(combined).not.toMatch(/\bmnd_[A-Za-z0-9_-]{8,}/);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 60_000);
});
