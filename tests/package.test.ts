import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

function walkJs(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...walkJs(full));
    else if (entry.endsWith(".js")) out.push(full);
  }
  return out;
}

describe("package zero-dependency and tarball contract", () => {
  // admits: boundary-io: asserts packages/{core,executor,mcp}/package.json declare zero runtime dependencies and compiled pure-WebCrypto dist modules emit zero node:* or third-party imports.
  test("all published packages declare dependencies:{} and compiled dist imports only allowed peers/relatives", () => {
    const specs: ReadonlyArray<{ readonly dir: string; readonly name: string; readonly allowedExternal: ReadonlySet<string> }> = [
      { dir: "packages/core", name: "@sibylline-labs/mandate", allowedExternal: new Set() },
      { dir: "packages/mcp", name: "@sibylline-labs/mandate-mcp", allowedExternal: new Set(["@sibylline-labs/mandate"]) },
      {
        dir: "packages/executor",
        name: "@sibylline-labs/mandate-executor",
        allowedExternal: new Set(["@sibylline-labs/mandate", "apps", "apps/operations/approval"]),
      },
      {
        dir: "packages/payments",
        name: "@sibylline-labs/mandate-payments",
        allowedExternal: new Set(["@sibylline-labs/mandate"]),
      },
    ];

    for (const spec of specs) {
      const pkg = JSON.parse(readFileSync(join(spec.dir, "package.json"), "utf8")) as {
        name: string;
        license: string;
        dependencies?: Record<string, string>;
      };
      expect(pkg.name).toBe(spec.name);
      expect(pkg.license).toBe("MIT");
      expect(pkg.dependencies).toEqual({});

      const jsFiles = spec.dir === "packages/core"
        ? [...walkJs("packages/core/dist/core"), ...walkJs("packages/core/dist/testing")]
        : walkJs(join(spec.dir, "dist"));
      expect(jsFiles.length).toBeGreaterThan(2);
      for (const file of jsFiles) {
        const src = readFileSync(file, "utf8");
        for (const m of src.matchAll(/\b(?:import|export)\b[^"']*from\s+["']([^"']+)["']/g)) {
          const imported = m[1]!;
          const allowed = imported.startsWith("./") || imported.startsWith("../") || spec.allowedExternal.has(imported);
          expect(allowed).toBe(true);
        }
      }
    }
  });

  // admits: boundary-io: stamps copies of every package with the release script, then packs and installs core, mcp, executor, and payments in an isolated Node consumer; npm refuses the install when a peer range excludes the stamped core.
  test("release-stamped tarballs peer on the core released with them, install cleanly, and run in an isolated Node consumer", () => {
    const scratchBase = join(process.cwd(), "data/scratch");
    mkdirSync(scratchBase, { recursive: true });
    const dir = mkdtempSync(join(scratchBase, "pkg-"));
    try {
      const packDir = join(dir, "pack");
      const consumerDir = join(dir, "consumer");
      mkdirSync(packDir, { recursive: true });
      mkdirSync(consumerDir, { recursive: true });

      const version = "9.8.7";
      const tarballs: Array<string> = [];
      for (const [name, corePeer] of [
        ["core", undefined],
        ["mcp", `^${version}`],
        ["executor", `^${version}`],
        ["payments", `^${version}`],
        ["lab", undefined],
      ] as const) {
        const pkgDir = join(dir, name);
        cpSync(join("packages", name), pkgDir, { recursive: true });
        const stamp = spawnSync("scripts/stamp-release.sh", [pkgDir, version], { encoding: "utf8" });
        expect(stamp.status).toBe(0);
        const stamped = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8")) as {
          version: string;
          peerDependencies?: Record<string, string>;
        };
        expect(stamped.version).toBe(version);
        expect(stamped.peerDependencies?.["@sibylline-labs/mandate"]).toBe(corePeer);
        if (name === "lab") continue; // self-contained bundle: nothing for the consumer to resolve
        const pack = spawnSync("npm", ["pack", "--ignore-scripts", "--silent", "--pack-destination", packDir], {
          cwd: pkgDir,
          encoding: "utf8",
        });
        expect(pack.status).toBe(0);
        tarballs.push(join(packDir, pack.stdout.trim()));
      }

      writeFileSync(
        join(consumerDir, "package.json"),
        JSON.stringify({ name: "isolated-consumer", private: true, type: "module" }),
      );
      const inst = spawnSync("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", ...tarballs], {
        cwd: consumerDir,
        encoding: "utf8",
      });
      expect(inst.status).toBe(0);

      // Verify ESM imports in Node across all three installed packages
      const check = spawnSync(
        "node",
        [
          "--input-type=module",
          "-e",
          `import { narrows, describeMandateScope, createMemoryAuthority, CORE_MANDATE_REGISTRY, GOVERNANCE_MANDATE_REGISTRY, signHttpRequest, verifyHttpRequest, createMemoryReplayStore, MANDATE_PROOF_HEADER, MANDATE_POP_HEADER } from "@sibylline-labs/mandate";
           import { createMcpMandateMiddleware } from "@sibylline-labs/mandate-mcp";
           import { createMandateVerifier, createMandateApproval } from "@sibylline-labs/mandate-executor/core";
           import { buildPaymentScope, createPaymentMandateGate, PAYMENT_MANDATE_REGISTRY } from "@sibylline-labs/mandate-payments";
           if (!narrows(["mandate:browser:act?ops=write&origin=docs.example"], "mandate:browser:act?ops=read&origin=docs.example", { registry: CORE_MANDATE_REGISTRY })) throw new Error("narrows failed");
           if (!narrows([buildPaymentScope({ maxCents: 1500, currency: "GBP" })], buildPaymentScope({ maxCents: 500, currency: "GBP", rail: "crossmint" }), { registry: PAYMENT_MANDATE_REGISTRY })) throw new Error("payments narrows failed");
           if (typeof createPaymentMandateGate !== "function") throw new Error("missing createPaymentMandateGate");
           if (!Object.hasOwn(GOVERNANCE_MANDATE_REGISTRY, "role:tpm")) throw new Error("missing governance registry");
           if (typeof signHttpRequest !== "function" || typeof verifyHttpRequest !== "function" || typeof createMemoryReplayStore !== "function") throw new Error("missing http pop exports");
           if (MANDATE_PROOF_HEADER !== "X-Mandate-Proof" || MANDATE_POP_HEADER !== "X-Mandate-Pop") throw new Error("bad header constants");
           if (!describeMandateScope("mandate:browser:act?ops=read&origin=docs.example")) throw new Error("describe failed");
           if (typeof createMemoryAuthority !== "function") throw new Error("missing createMemoryAuthority");
           const mw = createMcpMandateMiddleware({ scopeMapper: () => "mandate:browser:act?ops=read&origin=docs.example" });
           const denied = await mw.verify({ name: "browse", arguments: {} });
           if (denied.ok || denied.code !== "missing_mandate") throw new Error("mcp verify failed");
           const verifier = createMandateVerifier();
           const approval = createMandateApproval(() => "mandate:browser:act?ops=read&origin=docs.example", verifier);
           const decision = await approval({ toolName: "browse", toolInput: {}, signal: new AbortController().signal });
           if (decision !== "denied") throw new Error("executor approval failed");
           console.log("CONSUMER_OK");`,
        ],
        { cwd: consumerDir, encoding: "utf8" },
      );
      expect(check.status).toBe(0);
      expect(check.stdout.trim()).toBe("CONSUMER_OK");

      // Verify installed CLI bin runs cleanly
      const cli = spawnSync(join(consumerDir, "node_modules/.bin/mandate"), ["--version"], {
        cwd: consumerDir,
        encoding: "utf8",
      });
      expect(cli.status).toBe(0);
      expect(cli.stdout.trim()).toMatch(/^mandate \d+\.\d+\.\d+/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 60_000); // a dozen npm subprocesses
});
