/** Run the same cases in Bun, Node, and workerd, and compare the verdicts. */

import { join } from "node:path";
import * as mandate from "../../../packages/core/dist/index.js";
import * as payments from "../../../packages/payments/dist/index.js";
import { evaluateAll, type VerdictCase } from "../runtime/verdicts.mjs";
import type { Recorder } from "./report.js";
import type { WorkerdServer } from "./workerd.js";

const NODE_RUNNER = join(import.meta.dir, "../runtime/node-runner.mjs");
/** Keeps each workerd request and each Node start-up small enough to report progress on. */
const BATCH = 2_000;

async function inNode(cases: ReadonlyArray<VerdictCase>): Promise<Array<string>> {
  const proc = Bun.spawn(["node", NODE_RUNNER], { stdin: new Blob([JSON.stringify(cases)]), stdout: "pipe", stderr: "inherit" });
  const [text, code] = await Promise.all([new Response(proc.stdout).text(), proc.exited]);
  if (code !== 0) throw new Error(`node verdict runner exited ${code}`);
  return JSON.parse(text) as Array<string>;
}

/** `ok:<detail>` satisfies a wanted `ok`; any refusal code satisfies `refused`; a throw satisfies neither. */
export function meets(verdict: string, want: string): boolean {
  if (verdict.startsWith("threw:")) return false;
  const ok = verdict === "ok" || verdict.startsWith("ok:");
  if (want === "ok") return ok;
  return want === "refused" ? !ok : verdict === want;
}

/** Cases pass through JSON first, so every runtime (Bun included) sees the same values. */
export async function compareRuntimes(rec: Recorder, workerd: WorkerdServer, raw: ReadonlyArray<VerdictCase & { readonly seed?: number }>): Promise<void> {
  for (let at = 0; at < raw.length; at += BATCH) {
    const cases = JSON.parse(JSON.stringify(raw.slice(at, at + BATCH))) as Array<VerdictCase & { seed?: number }>;
    const [bun, node, worker] = await Promise.all([
      evaluateAll(mandate, payments, cases),
      inNode(cases),
      workerd.post<Array<string>>("/verdicts", cases),
    ]);
    cases.forEach((item, i) => {
      const seen = { bun: bun[i]!, node: node[i]!, workerd: worker[i]! };
      const seed = item.seed ?? null;
      rec.check(seen.bun === seen.node && seen.bun === seen.workerd, "runtime-parity", seed, () => `${item.id}: ${JSON.stringify(seen)}`);
      rec.check(!Object.values(seen).some((v) => v.startsWith("threw:")), "no-throw", seed, () => `${item.id}: ${JSON.stringify(seen)}`);
      if (item.want !== undefined) {
        rec.check(meets(seen.bun, item.want), "expected-verdict", seed, () => `${item.id}: got ${seen.bun}, want ${item.want}`);
      }
      rec.hit(`${item.kind}:${seen.bun.split(":")[0]}`);
    });
  }
}
