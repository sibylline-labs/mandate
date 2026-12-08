/**
 * Execute 100% of `vectors/*.json` against compiled `packages/core/dist/index.js`
 * PLUS `@sibylline-labs/mandate-executor/core` and `@sibylline-labs/mandate-mcp`
 * middleware checks inside Cloudflare `workerd` with ZERO `nodejs_compat` flags.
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
const httpPop = readFileSync("vectors/http-pop.json", "utf8");

const entrySource = `
import * as mandate from "../../packages/core/dist/index.js";
import * as mandateExec from "../../packages/executor/dist/core.js";
import * as mandateMcp from "../../packages/mcp/dist/index.js";
import { runGoldenVectors } from "../../tests/runtimes/vector-runner.mjs";

const suites = {
  offline: ${offline},
  narrows: ${narrows},
  stamp: ${stamp},
  legacy: ${legacy},
  httpPop: ${httpPop},
};

export default {
  async test() {
    const summary = await runGoldenVectors(mandate, suites);
    if (summary.failures.length > 0 || summary.total !== 72) {
      throw new Error("workerd vector failures: " + JSON.stringify(summary.failures));
    }

    const validCase = suites.offline.cases.find((c) => c.expect?.ok === true && c.options?.requiredScope);
    if (!validCase) throw new Error("missing positive offline golden vector");

    // Verify @sibylline-labs/mandate-executor/core inside workerd (zero nodejs_compat)
    const verifier = mandateExec.createMandateVerifier({
      now: () => validCase.options.now,
      offline: { expectedRpId: validCase.options.expectedRpId, expectedOrigin: validCase.options.expectedOrigin },
      signUrl: ({ scope }) => "https://signer.example.com/sign?scope=" + encodeURIComponent(scope),
    });
    const approval = mandateExec.createMandateApproval(
      ({ toolName }) => (toolName === "guarded.op" ? validCase.options.requiredScope : null),
      verifier,
    );
    const signal = new AbortController().signal;
    if ((await approval({ toolName: "guarded.op", toolInput: { _mandate: validCase.proof }, signal })) !== "approved") {
      throw new Error("executor/core workerd approval expected approved");
    }
    if ((await approval({ toolName: "guarded.op", toolInput: {}, signal })) !== "denied") {
      throw new Error("executor/core workerd missing mandate expected denied");
    }

    // Verify @sibylline-labs/mandate-mcp inside workerd (zero nodejs_compat)
    const mcp = mandateMcp.createMcpMandateMiddleware({
      scopeMapper: (name) => (name === "guarded_tool" ? validCase.options.requiredScope : null),
      now: () => validCase.options.now,
      offline: { expectedRpId: validCase.options.expectedRpId, expectedOrigin: validCase.options.expectedOrigin },
      signUrl: ({ scope }) => "https://signer.example.com/sign?scope=" + encodeURIComponent(scope),
    });
    let strippedHeader = "not-called";
    const handler = mcp.wrapFetchHandler(async (req) => {
      strippedHeader = String(req.headers.get("x-mandate"));
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { ok: true } }), {
        headers: { "content-type": "application/json" },
      });
    });
    const okRes = await handler(
      new Request("https://worker.example.com/mcp", {
        method: "POST",
        headers: { "content-type": "application/json", "x-mandate": JSON.stringify(validCase.proof) },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "guarded_tool", arguments: {} } }),
      }),
    );
    const okJson = await okRes.json();
    if (!okJson.result?.ok || strippedHeader !== "null") {
      throw new Error("mcp workerd fetch handler failed: " + JSON.stringify({ okJson, strippedHeader }));
    }
    const deniedRes = await handler(
      new Request("https://worker.example.com/mcp", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "guarded_tool", arguments: {} } }),
      }),
    );
    const deniedJson = await deniedRes.json();
    if (deniedJson.result?.structuredContent?.code !== "missing_mandate" || !deniedJson.result?.structuredContent?.sign_url) {
      throw new Error("mcp workerd denial failed: " + JSON.stringify(deniedJson));
    }

    console.log("workerd: " + summary.passed + "/" + summary.total + " golden vectors + executor/core + mcp passed (zero nodejs_compat)");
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
