/** Spread one shard over several local processes and merge what they report. */

import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import type { CampaignOptions } from "./options.js";
import type { CampaignResult } from "./report.js";

const ENTRY = join(import.meta.dir, "../../../scripts/fuzz.ts");

export async function runJobs(name: string, options: CampaignOptions): Promise<CampaignResult> {
  const { range, inject, url } = options;
  const jobs = Math.min(options.jobs, range.count);
  const scratch = join(process.cwd(), "data/scratch/fuzz", `jobs-${process.pid}`);
  const root = options.out ?? scratch;
  try {
    const parts = await Promise.all(
      Array.from({ length: jobs }, async (_, job): Promise<CampaignResult> => {
        const out = join(root, `${name}-${options.shard}-job-${job}`);
        mkdirSync(out, { recursive: true });
        const args = ["--seed", range.start, "--seeds", range.count, "--shard", job, "--shards", jobs, "--out", out].map(String);
        if (inject !== null) args.push("--inject", inject);
        if (url !== null) args.push("--url", url);
        const proc = Bun.spawn([process.execPath, ENTRY, name, ...args], { stdout: "ignore", stderr: "pipe" });
        const [stderr, code] = await Promise.all([new Response(proc.stderr).text(), proc.exited]);
        try {
          return JSON.parse(readFileSync(join(out, `${name}-${job}.json`), "utf8")) as CampaignResult;
        } catch {
          // No report means the process died, which is itself a failure.
          return { campaign: name, checks: 1, hazards: {}, notes: [], failures: [{ seed: null, check: "job-finished", detail: `job ${job} exited ${code}: ${stderr.slice(-500)}` }] };
        }
      }),
    );
    const hazards: Record<string, number> = {};
    for (const part of parts) for (const [k, n] of Object.entries(part.hazards)) hazards[k] = (hazards[k] ?? 0) + n;
    return {
      campaign: parts[0]!.campaign,
      checks: parts.reduce((n, p) => n + p.checks, 0),
      hazards: Object.fromEntries(Object.entries(hazards).sort(([a], [b]) => (a < b ? -1 : 1))),
      failures: parts.flatMap((p) => p.failures),
      notes: [`${jobs} processes`, ...parts.flatMap((p) => p.notes)],
    };
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}
