/**
 * Execute 100% of `vectors/*.json` against compiled `packages/core/dist/index.js`
 * inside Cloudflare `workerd` with ZERO `nodejs_compat` flags.
 */

import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const WORK_DIR = join(process.cwd(), "data/workerd-test");
rmSync(WORK_DIR, { recursive: true, force: true });
mkdirSync(WORK_DIR, { recursive: true });

const offline = readFileSync("vectors/offline-v1.json", "utf8");
const narrows = readFileSync("vectors/narrows-v1.json", "utf8");
const stamp = readFileSync("vectors/stamp-v1.json", "utf8");
const legacy = readFileSync("vectors/legacy-attestation-v1.json", "utf8");

const entrySource = `
import * as mandate from "../../packages/core/dist/index.js";
import { runGoldenVectors } from "../../tests/runtimes/vector-runner.mjs";

const suites = {
  offline: ${offline},
  narrows: ${narrows},
  stamp: ${stamp},
  legacy: ${legacy},
};

export default {
  async test() {
    const summary = await runGoldenVectors(mandate, suites);
    if (summary.failures.length > 0 || summary.total !== 49) {
      throw new Error("workerd vector failures: " + JSON.stringify(summary.failures));
    }
    console.log("workerd: " + summary.passed + "/" + summary.total + " golden vectors passed (zero nodejs_compat)");
  },
};
`;

const entryPath = join(WORK_DIR, "entry.mjs");
writeFileSync(entryPath, entrySource, "utf8");

const bundled = await Bun.build({
  entrypoints: [entryPath],
  outdir: WORK_DIR,
  naming: "worker.mjs",
  target: "browser",
  format: "esm",
  minify: false,
});

if (!bundled.success) {
  for (const log of bundled.logs) console.error(log);
  process.exit(1);
}

const capnp = `using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "mandate-vectors", worker = .mandateWorker),
  ],
);

const mandateWorker :Workerd.Worker = (
  modules = [
    (name = "worker.mjs", esModule = embed "worker.mjs"),
  ],
  compatibilityDate = "2026-10-01",
);
`;

const capnpPath = join(WORK_DIR, "workerd.capnp");
writeFileSync(capnpPath, capnp, "utf8");

const run = spawnSync("bunx", ["workerd", "test", capnpPath], { stdio: "inherit" });
rmSync(WORK_DIR, { recursive: true, force: true });
process.exit(run.status ?? 1);
