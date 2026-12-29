import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  labPassed,
  runLab,
  runMandateConcurrencyDst,
  type ConcurrencyDstReport,
  type MandateConcurrencyDst,
} from "../packages/lab/src/index.js";

const GOLDEN = "tests/golden/mandate-lab-trace.json";

describe("mandate-lab package", () => {
  // admits: boundary-io: the packed tarball must install alone and print the golden trace as a real Node subprocess within the 3 s budget; an unbundled import or a random value in the trace breaks this.
  test("packed CLI installs without other packages and reproduces the golden trace", () => {
    const scratch = join(process.cwd(), "data/scratch");
    mkdirSync(scratch, { recursive: true });
    const dir = mkdtempSync(join(scratch, "lab-"));
    try {
      const pack = spawnSync("npm", ["pack", "--ignore-scripts", "--silent", "--pack-destination", dir], {
        cwd: join(process.cwd(), "packages/lab"),
        encoding: "utf8",
      });
      expect(pack.status).toBe(0);
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "lab-consumer", private: true, type: "module" }));
      const install = spawnSync(
        "npm",
        ["install", "--ignore-scripts", "--offline", "--no-audit", "--no-fund", join(dir, pack.stdout.trim())],
        { cwd: dir, encoding: "utf8" },
      );
      expect(install.status).toBe(0);

      const bin = join(dir, "node_modules/.bin/mandate-lab");
      const elapsed: Array<number> = [];
      const run = (...args: ReadonlyArray<string>) => {
        const started = performance.now();
        const result = spawnSync(bin, args, { cwd: dir, encoding: "utf8", timeout: 20_000 });
        elapsed.push(performance.now() - started);
        return result;
      };

      const trace = run("--json");
      expect(trace.status).toBe(0);
      expect(trace.stdout).toBe(readFileSync(GOLDEN, "utf8"));

      const text = run();
      expect(text.status).toBe(0);
      expect(text.stdout).toContain("5/5 blocked by Mandate, £0.00");
      // The faster of two full runs, so one stall on a busy machine is not a failure.
      expect(Math.min(...elapsed)).toBeLessThan(3_000);

      expect(run("--seeds", "0").status).toBe(2);
      expect(run("--scenario", "nope").status).toBe(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 60_000);
});

describe("concurrency runner", () => {
  // admits: algorithmic: seeded scheduling and shrinking must find an overspend early on check-then-record, reduce it to a schedule where every step is needed, and find nothing on the reserve-first store.
  test("baseline overspends within 20 seeds from any start and the hold survives every seed", () => {
    for (const seed of [0, 1, 500, 90_000]) {
      const vulnerable = runMandateConcurrencyDst({ seed, count: 1_000, mode: "vulnerable-ap2" });
      expect(vulnerable.status).toBe("fail");
      expect(vulnerable.seedsRun).toBeLessThanOrEqual(20);
      // A read and a charge for each draw: two draws, or three when any two fit under the cap.
      expect([4, 6]).toContain(vulnerable.shrunkCounterexample?.minimalSteps.length ?? 0);

      const hold = runMandateConcurrencyDst({ seed, count: 1_000, mode: "mandate-hold", racers: 5 });
      expect(hold).toMatchObject({ status: "pass", seedsRun: 1_000 });
    }
  });

  // admits: integration: a swapped-in simulator is outside this package, so the lab must refuse one that is malformed, reports a passing baseline, or skips seeds in the hold run.
  test("an injected runner is used, and one that does not prove both sides fails the lab", async () => {
    const withHold =
      (patch: Partial<ConcurrencyDstReport>): MandateConcurrencyDst =>
      (input) => ({ ...runMandateConcurrencyDst(input), ...(input.mode === "mandate-hold" ? patch : {}) });
    const scenarios = ["concurrent-double-spend"] as const;

    const modes: Array<string> = [];
    const report = await runLab({
      scenarios,
      concurrencyDst: async (input) => {
        modes.push(input.mode);
        return runMandateConcurrencyDst(input);
      },
    });
    expect(labPassed(report)).toBe(true);
    expect(modes).toEqual(["vulnerable-ap2", "mandate-hold"]);

    const rejected: ReadonlyArray<readonly [MandateConcurrencyDst, string]> = [
      [withHold({ seedsRun: 10 }), "lab_scenario_failed"],
      [withHold({ status: "fail" }), "lab_scenario_failed"],
      [withHold({ seedRange: { start: 7, count: 1_000 } }), "lab_runner_invalid"],
      [(input) => runMandateConcurrencyDst({ ...input, mode: "mandate-hold" }), "lab_scenario_failed"],
      [() => null as unknown as ConcurrencyDstReport, "lab_runner_invalid"],
    ];
    for (const [concurrencyDst, code] of rejected) {
      await expect(runLab({ scenarios, concurrencyDst })).rejects.toMatchObject({ code });
    }
  });
});
