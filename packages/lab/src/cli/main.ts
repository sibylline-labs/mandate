/** `mandate-lab` argument handling. stdout carries the result, stderr carries diagnostics. */

import { readFileSync } from "node:fs";
import { MAX_SEED, MAX_SEED_COUNT } from "../concurrency/runner.js";
import { DEFAULT_SEED, DEFAULT_SEED_COUNT, labPassed, runLab, traceDigest } from "../lab.js";
import { LabError, SCENARIO_IDS, type ScenarioId } from "../types.js";
import { renderReport } from "./render.js";

export interface LabCliIo {
  readonly stdout: (line: string) => void;
  readonly stderr: (line: string) => void;
}

const USAGE = [
  "Usage: mandate-lab [options]",
  "",
  "Replays five protocol failures in AP2 v0.2 and Verifiable Intent v0.1, then runs Mandate on the same inputs.",
  "No account, network access or configuration needed.",
  "",
  "Options:",
  "  --scenario <id>  Run one scenario",
  `  --seed <n>       First seed for the concurrency search (default ${DEFAULT_SEED})`,
  `  --seeds <n>      Number of seeds to search, up to ${MAX_SEED_COUNT} (default ${DEFAULT_SEED_COUNT})`,
  "  --json           Print the full trace, with no timings",
  "  --help, -h       Show help",
  "  --version, -V    Show version",
  "",
  "Scenarios:",
  ...SCENARIO_IDS.map((id) => `  ${id}`),
  "",
  "Exit codes: 0 every attack reproduced and Mandate blocked it, 1 otherwise, 2 bad usage",
].join("\n");

interface Options {
  json: boolean;
  scenario?: ScenarioId;
  seed: number;
  seeds: number;
}

const isScenarioId = (value: string): value is ScenarioId => (SCENARIO_IDS as ReadonlyArray<string>).includes(value);

function parseInteger(raw: string, min: number, max: number): number | null {
  const value = /^(?:0|[1-9][0-9]{0,15})$/.test(raw) ? Number(raw) : Number.NaN;
  return value >= min && value <= max ? value : null;
}

function parseOptions(argv: ReadonlyArray<string>): Options | string {
  const options: Options = { json: false, seed: DEFAULT_SEED, seeds: DEFAULT_SEED_COUNT };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;
    if (token === "--json") {
      options.json = true;
      continue;
    }
    const eq = token.indexOf("=");
    const name = eq === -1 ? token : token.slice(0, eq);
    if (name !== "--scenario" && name !== "--seed" && name !== "--seeds") return `Unknown argument: ${token}`;
    const value = eq === -1 ? argv[++i] : token.slice(eq + 1);
    if (value === undefined) return `${name} requires a value`;
    if (name === "--scenario") {
      if (!isScenarioId(value)) return `Unknown scenario: ${value}`;
      options.scenario = value;
      continue;
    }
    const parsed = name === "--seed" ? parseInteger(value, 0, MAX_SEED) : parseInteger(value, 1, MAX_SEED_COUNT);
    if (parsed === null) return `${name} is out of range: ${value}`;
    if (name === "--seed") options.seed = parsed;
    else options.seeds = parsed;
  }
  return options.seed + options.seeds - 1 > MAX_SEED ? `--seed plus --seeds must stay within ${MAX_SEED}` : options;
}

function readVersion(): string {
  const manifest = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as { version: string };
  return manifest.version;
}

export async function runLabCli(argv: ReadonlyArray<string>, io: LabCliIo): Promise<number> {
  if (argv.includes("--help") || argv.includes("-h")) {
    io.stdout(USAGE);
    return 0;
  }
  if (argv.includes("--version") || argv.includes("-V")) {
    io.stdout(`mandate-lab ${readVersion()}`);
    return 0;
  }
  const options = parseOptions(argv);
  if (typeof options === "string") {
    io.stderr(`${options}\n\n${USAGE}`);
    return 2;
  }

  const started = performance.now();
  try {
    const report = await runLab({
      seed: options.seed,
      seedCount: options.seeds,
      ...(options.scenario !== undefined ? { scenarios: [options.scenario] } : {}),
    });
    io.stdout(
      options.json
        ? JSON.stringify(report, null, 2)
        : renderReport(report, { digest: await traceDigest(report), elapsedMs: performance.now() - started }),
    );
    return labPassed(report) ? 0 : 1;
  } catch (error) {
    if (!(error instanceof LabError)) throw error;
    io.stderr(`FAIL  ${error.code}  ${error.message}`);
    return 1;
  }
}
