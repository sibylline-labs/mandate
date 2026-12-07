import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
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
  // admits: boundary-io: asserts packages/core/package.json declares zero runtime dependencies and compiled dist/core+dist/testing emit zero external or node:* imports; TS cannot check package.json or built JS imports.
  test("packages/core/package.json has dependencies:{} and built dist/core+dist/testing import zero external packages", () => {
    const pkg = JSON.parse(readFileSync("packages/core/package.json", "utf8")) as {
      name: string;
      license: string;
      dependencies?: Record<string, string>;
    };
    expect(pkg.name).toBe("@sibylline-labs/mandate");
    expect(pkg.license).toBe("MIT");
    expect(pkg.dependencies).toEqual({});

    const jsFiles = [...walkJs("packages/core/dist/core"), ...walkJs("packages/core/dist/testing")];
    expect(jsFiles.length).toBeGreaterThan(10);
    for (const file of jsFiles) {
      const src = readFileSync(file, "utf8");
      for (const m of src.matchAll(/\b(?:import|export)\b[^"']*from\s+["']([^"']+)["']/g)) {
        const spec = m[1]!;
        expect(spec.startsWith("./") || spec.startsWith("../")).toBe(true);
      }
    }
  });

  // admits: boundary-io: packs packages/core with npm pack and installs the tarball into an isolated consumer directory to verify Node ESM import and CLI binary execution with zero workspace links.
  test("npm pack tarball installs cleanly and executes ESM API and mandate CLI in an isolated Node consumer", () => {
    const scratchBase = join(process.cwd(), "data/scratch");
    mkdirSync(scratchBase, { recursive: true });
    const dir = mkdtempSync(join(scratchBase, "pkg-"));
    try {
      const packDir = join(dir, "pack");
      const consumerDir = join(dir, "consumer");
      mkdirSync(packDir, { recursive: true });
      mkdirSync(consumerDir, { recursive: true });

      const pack = spawnSync("npm", ["pack", "--ignore-scripts", "--silent", "--pack-destination", packDir], {
        cwd: join(process.cwd(), "packages/core"),
        encoding: "utf8",
      });
      expect(pack.status).toBe(0);
      const tarball = join(packDir, pack.stdout.trim());

      writeFileSync(
        join(consumerDir, "package.json"),
        JSON.stringify({ name: "isolated-consumer", private: true, type: "module" }),
      );
      const inst = spawnSync("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", tarball], {
        cwd: consumerDir,
        encoding: "utf8",
      });
      expect(inst.status).toBe(0);

      // Verify ESM import in Node directly from installed package
      const check = spawnSync(
        "node",
        [
          "--input-type=module",
          "-e",
          `import { narrows, describeMandateScope, createMemoryAuthority } from "@sibylline-labs/mandate";
           if (!narrows(["mandate:browser:act?ops=write&origin=docs.example"], "mandate:browser:act?ops=read&origin=docs.example")) throw new Error("narrows failed");
           if (!describeMandateScope("mandate:browser:act?ops=read&origin=docs.example")) throw new Error("describe failed");
           if (typeof createMemoryAuthority !== "function") throw new Error("missing createMemoryAuthority");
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
  });
});
