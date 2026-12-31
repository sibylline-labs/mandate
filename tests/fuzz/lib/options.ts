/** Command-line options shared by every campaign, and the split of a seed range over shards. */

import { parseArgs } from "node:util";

export interface CampaignOptions {
  readonly seed: number;
  /** Seeds in the whole run, before sharding. */
  readonly seeds: number;
  readonly shard: number;
  readonly shards: number;
  /** Local processes to spread this shard over, where a campaign supports it. */
  readonly jobs: number;
  /** Directory for attestations and reports, or `null` to write none. */
  readonly out: string | null;
  /** Plant a named fault, to show that the campaign finds it. */
  readonly inject: string | null;
  /** Target of the browser campaign. Defaults to the local playground. */
  readonly url: string | null;
  /** Print latency budgets without failing on them, for a machine that is busy with other work. */
  readonly reportLatency: boolean;
  /** The seed range this process owns. */
  readonly range: SeedRange;
}

export interface SeedRange {
  readonly start: number;
  readonly count: number;
}

const MAX_SEED = 0xffff_ffff;

/** Shard `k` (0-based) of `n`: contiguous ranges that cover every seed once and differ in size by at most one. */
export function shardRange(seed: number, seeds: number, shard: number, shards: number): SeedRange {
  const base = Math.floor(seeds / shards);
  const extra = seeds % shards;
  return { start: seed + shard * base + Math.min(shard, extra), count: base + (shard < extra ? 1 : 0) };
}

export class UsageError extends Error {}

export const USAGE_FLAGS =
  "[--seed <n>] [--seeds <n> | --iterations <n>] [--shard <k> --shards <n>] [--jobs <n>] [--out <dir>] [--inject <fault>] [--url <url>] [--report-latency]";

export function parseOptions(argv: ReadonlyArray<string>, defaultSeeds: number): CampaignOptions {
  let values;
  try {
    ({ values } = parseArgs({
      args: [...argv],
      strict: true,
      options: {
        seed: { type: "string" },
        seeds: { type: "string" },
        iterations: { type: "string" },
        count: { type: "string" },
        shard: { type: "string" },
        shards: { type: "string" },
        jobs: { type: "string" },
        out: { type: "string" },
        inject: { type: "string" },
        url: { type: "string" },
        "report-latency": { type: "boolean" },
      },
    }));
  } catch (error) {
    throw new UsageError(error instanceof Error ? error.message : String(error));
  }
  const int = (name: string, raw: string | undefined, fallback: number, min: number, max: number): number => {
    if (raw === undefined) return fallback;
    const n = Number(raw);
    if (!/^\d+$/.test(raw) || n < min || n > max) throw new UsageError(`--${name} must be an integer from ${min} to ${max}`);
    return n;
  };
  const given = [values.seeds, values.iterations, values.count].filter((v) => v !== undefined);
  if (given.length > 1) throw new UsageError("--seeds, --iterations and --count are the same option: give one");
  if ((values.shard === undefined) !== (values.shards === undefined)) throw new UsageError("--shard and --shards go together");

  const seed = int("seed", values.seed, 1, 0, MAX_SEED);
  const seeds = int("seeds", given[0], defaultSeeds, 1, MAX_SEED - seed + 1);
  const shards = int("shards", values.shards, 1, 1, 4096);
  const shard = int("shard", values.shard, 0, 0, shards - 1);
  return {
    seed,
    seeds,
    shard,
    shards,
    jobs: int("jobs", values.jobs, 1, 1, 64),
    out: values.out ?? null,
    inject: values.inject ?? null,
    url: values.url ?? null,
    reportLatency: values["report-latency"] === true,
    range: shardRange(seed, seeds, shard, shards),
  };
}
