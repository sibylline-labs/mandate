/**
 * Entry point of the adversarial suite: `bun scripts/fuzz.ts <campaign> [options]`.
 *
 * Needs `bun run build` first: every campaign attacks the compiled packages in `packages/<name>/dist`.
 * Exits 0 when the campaign holds, 1 when it found something, and 2 on bad usage.
 */

import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runJobs } from "../tests/fuzz/lib/jobs.js";
import { parseOptions, USAGE_FLAGS, UsageError, type CampaignOptions } from "../tests/fuzz/lib/options.js";
import type { CampaignResult } from "../tests/fuzz/lib/report.js";

interface Campaign {
  readonly summary: string;
  /** Seeds of a smoke run. */
  readonly seeds: number;
  readonly load: () => Promise<(options: CampaignOptions) => Promise<CampaignResult>>;
}

const CAMPAIGNS: Readonly<Record<string, Campaign>> = {
  self: { summary: "the suite's own shard arithmetic, generator, shrinker, and repro commands", seeds: 1, load: async () => (await import("../tests/fuzz/campaigns/self.js")).runSelf },
  crypto: { summary: "signatures, keys, and WebAuthn in Bun, Node, and workerd", seeds: 1_000, load: async () => (await import("../tests/fuzz/campaigns/crypto.js")).runCrypto },
  lattice: { summary: "scope containment, grammar, displayed text, and canonical JSON", seeds: 1_000, load: async () => (await import("../tests/fuzz/campaigns/lattice.js")).runLattice },
  "wire-pop": { summary: "token confusion, delegation chains, and HTTP proof of possession", seeds: 300, load: async () => (await import("../tests/fuzz/campaigns/wire-pop.js")).runWirePop },
  redaction: { summary: "planted secrets in results, errors, logs, and CLI output", seeds: 100, load: async () => (await import("../tests/fuzz/campaigns/redaction.js")).runRedaction },
  financial: { summary: "spend ledger, card, gate, and authority simulation", seeds: 1_000, load: async () => (await import("../tests/fuzz/campaigns/financial.js")).runFinancial },
  mutation: { summary: "security mutants and refusal-code reachability", seeds: 1, load: async () => (await import("../tests/fuzz/campaigns/mutation.js")).runMutation },
  stress: { summary: "memory under load, worst-case latency, and `mandate exec` arguments", seeds: 1, load: async () => (await import("../tests/fuzz/campaigns/stress.js")).runStress },
  redteam: { summary: "browser passkey attacks and a crashing Worker", seeds: 1, load: async () => (await import("../tests/fuzz/campaigns/redteam.js")).runRedteam },
};

const usage = (): string =>
  [`usage: bun scripts/fuzz.ts <campaign> ${USAGE_FLAGS}`, "", ...Object.entries(CAMPAIGNS).map(([name, c]) => `  ${name.padEnd(10)} ${c.summary} (default ${c.seeds} seeds)`), `  ${"smoke".padEnd(10)} every campaign except mutation, at its default size`].join("\n");

function print(result: CampaignResult, options: CampaignOptions, ms: number): void {
  const ok = result.failures.length === 0;
  const range = `seeds ${options.range.start}..${options.range.start + options.range.count - 1}`;
  console.log(`${ok ? "PASS" : "FAIL"}  ${result.campaign}: ${result.checks} checks, ${range}, shard ${options.shard}/${options.shards}, ${(ms / 1000).toFixed(1)}s`);
  for (const [name, n] of Object.entries(result.hazards)) console.log(`      ${name}: ${n}`);
  for (const note of result.notes) console.log(`note  ${note}`);
  for (const f of result.failures) console.log(`FAIL  ${f.check}${f.seed === null ? "" : ` (--seed ${f.seed} --seeds 1)`}: ${f.detail}`);
}

/** Every campaign at its smoke size, one after another. Mutants take minutes, so they have their own command. */
async function smoke(rest: ReadonlyArray<string>): Promise<number> {
  const failed: Array<string> = [];
  for (const name of Object.keys(CAMPAIGNS).filter((n) => n !== "mutation")) {
    // A smoke run shares its machine, so a slow answer is printed and does not fail it.
    const args = [name, ...rest, ...(name === "stress" ? ["--report-latency"] : [])];
    const proc = Bun.spawn([process.execPath, import.meta.path, ...args], { stdout: "inherit", stderr: "inherit" });
    const code = await proc.exited;
    if (code === 2) return 2;
    if (code !== 0) failed.push(name);
  }
  console.log(failed.length === 0 ? "fuzz smoke: PASSED" : `fuzz smoke: FAILED (${failed.join(", ")})`);
  return failed.length === 0 ? 0 : 1;
}

async function main([name, ...rest]: ReadonlyArray<string>): Promise<number> {
  const campaign = name !== undefined && Object.hasOwn(CAMPAIGNS, name) ? CAMPAIGNS[name] : undefined;
  if (name === "--help" || name === "-h") {
    console.log(usage());
    return 0;
  }
  if (name === "smoke") return smoke(rest);
  if (campaign === undefined) {
    console.error(`${name === undefined ? "no campaign given" : `unknown campaign: ${name}`}\n${usage()}`);
    return 2;
  }
  let options: CampaignOptions;
  try {
    options = parseOptions(rest, campaign.seeds);
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    console.error(`${error.message}\n${usage()}`);
    return 2;
  }
  if (!existsSync("packages/payments/dist/index.js")) {
    console.error("no compiled packages: run `bun run build` first");
    return 2;
  }
  const started = performance.now();
  let result: CampaignResult;
  try {
    result = options.jobs > 1 && options.range.count > 1 ? await runJobs(name!, options) : await (await campaign.load())(options);
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    console.error(error.message);
    return 2;
  }
  const ms = performance.now() - started;
  print(result, options, ms);
  if (options.out !== null) {
    mkdirSync(options.out, { recursive: true });
    writeFileSync(join(options.out, `${name}-${options.shard}.json`), `${JSON.stringify({ ...result, seedRange: options.range, durationMs: ms }, null, 2)}\n`);
  }
  return result.failures.length === 0 ? 0 : 1;
}

if (import.meta.main) process.exit(await main(process.argv.slice(2)));
