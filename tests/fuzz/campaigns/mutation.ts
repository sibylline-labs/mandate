/**
 * `fuzz:mutation`: switch off one security guard at a time and require the suite to notice.
 * The working tree is never touched: each worker mutates its own copy of the compiled packages.
 */

import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { join } from "node:path";
import { EQUIVALENT } from "../lib/equivalent.js";
import { compile, mutantsOf, TARGETS, type Mutant } from "../lib/mutants.js";
import { shardRange, type CampaignOptions } from "../lib/options.js";
import { Recorder, type CampaignResult } from "../lib/report.js";

const PACKAGES = ["core", "executor", "lab", "mcp", "payments"] as const;
/** Longer than any clean run. A mutant that hangs has been noticed. */
const TIMEOUT_MS = 60_000;

/** Which part of the oracle most likely sees a change to this file. Only affects speed. */
const FIRST: ReadonlyArray<readonly [RegExp, string]> = [
  [/crypto\/|encoding\//, "crypto"],
  [/http\/|offline\/verify/, "wire"],
  [/scope\//, "lattice"],
  [/spend\//, "money"],
  [/errors\//, "redaction"],
];

function prepare(dir: string): void {
  mkdirSync(join(dir, "node_modules/@sibylline-labs"), { recursive: true });
  for (const name of PACKAGES) {
    cpSync(`packages/${name}/dist`, join(dir, "packages", name, "dist"), { recursive: true });
    cpSync(`packages/${name}/package.json`, join(dir, "packages", name, "package.json"));
  }
  for (const name of PACKAGES) {
    const { name: published } = JSON.parse(readFileSync(`packages/${name}/package.json`, "utf8")) as { name: string };
    symlinkSync(join(dir, "packages", name), join(dir, "node_modules", published));
  }
  for (const path of ["tests/fuzz", "tests/support", "tests/runtimes", "vectors"]) cpSync(path, join(dir, path), { recursive: true });
  // Stops Bun from finding the repository's tsconfig, whose `paths` point at the unmutated source.
  writeFileSync(join(dir, "tsconfig.json"), "{}\n");
}

interface Run {
  readonly killed: boolean;
  readonly output: string;
}

async function oracle(dir: string, args: ReadonlyArray<string>): Promise<Run> {
  const proc = Bun.spawn([process.execPath, "tests/fuzz/runtime/oracle-main.ts", ...args], { cwd: dir, stdout: "pipe", stderr: "pipe" });
  const timer = setTimeout(() => proc.kill("SIGKILL"), TIMEOUT_MS);
  const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  clearTimeout(timer);
  return { killed: code !== 0, output: (stdout.trim() || stderr.trim()).slice(0, 300) };
}

const documentedCodes = (): ReadonlyArray<string> => [...readFileSync("docs/ERRORS.md", "utf8").matchAll(/^### `([a-z0-9_]+)`/gm)].map((m) => m[1]!);

export async function runMutation({ shard, shards, inject, out }: CampaignOptions): Promise<CampaignResult> {
  const rec = new Recorder("fuzz:mutation");
  const root = join(process.cwd(), "data/scratch/fuzz", `mutants-${process.pid}`);
  const workers = Math.max(1, Math.min(8, availableParallelism() - 1));
  try {
    prepare(join(root, "w0"));
    // A clean copy must pass, or every mutant would look killed. The same run lists the codes it saw.
    const clean = Bun.spawn([process.execPath, "tests/fuzz/runtime/oracle-main.ts", "--codes"], { cwd: join(root, "w0"), stdout: "pipe", stderr: "pipe" });
    const [text, errors, code] = await Promise.all([new Response(clean.stdout).text(), new Response(clean.stderr).text(), clean.exited]);
    if (!rec.check(code === 0, "clean-run-passes", null, () => `${text}${errors}`)) return rec.result();
    const seen = new Set(JSON.parse(text.trim().split("\n").at(-1)!) as ReadonlyArray<string>);
    const documented = documentedCodes();
    rec.check(documented.length > 50, "codes-parsed", null, () => `${documented.length} codes in docs/ERRORS.md`);
    for (const c of documented) rec.check(seen.has(c), "code-reachable", null, () => `docs/ERRORS.md lists \`${c}\`, and no real call returned it`);
    rec.hit("refusal codes reached", documented.filter((c) => seen.has(c)).length);

    const all = TARGETS.flatMap(mutantsOf);
    const ids = new Set(all.map((m) => m.id));
    for (const id of Object.keys(EQUIVALENT)) if (!ids.has(id)) rec.note(`equivalent-mutant entry no longer matches any code: ${id}`);
    const { start, count } = shardRange(0, all.length, shard, shards);
    const mine = all.slice(start, start + count);
    const queue = mine.filter((m) => !Object.hasOwn(EQUIVALENT, m.id));
    rec.hit("equivalent mutants skipped", mine.length - queue.length);

    const survivors: Array<Mutant> = [];
    await Promise.all(
      Array.from({ length: workers }, async (_, w) => {
        const dir = join(root, `w${w}`);
        if (w > 0) prepare(dir);
        for (let mutant = queue.shift(); mutant !== undefined; mutant = queue.shift()) {
          const { path, js } = compile(mutant);
          const target = join(dir, path);
          if (!existsSync(target)) throw new Error(`${path} is not a compiled file`);
          const original = readFileSync(target, "utf8");
          writeFileSync(target, js);
          const stage = FIRST.find(([re]) => re.test(mutant.file))?.[1] ?? "doors";
          // `--inject blind` runs an oracle that checks almost nothing, to show that survivors are reported.
          const { killed } = await oracle(dir, inject === "blind" ? ["--only", "redaction"] : ["--first", stage]);
          writeFileSync(target, original);
          rec.hit(killed ? "killed" : "survived");
          if (!killed) survivors.push(mutant);
        }
      }),
    );
    for (const { id, file, line } of survivors) rec.check(false, "mutant-killed", null, () => `${id} (${file}:${line})`);
    rec.check(survivors.length === 0, "kill-rate", null, () => `${survivors.length} mutants survived`);
    if (out !== null) {
      mkdirSync(out, { recursive: true });
      writeFileSync(join(out, `survivors-${shard}.json`), `${JSON.stringify(survivors.map(({ id, line }) => ({ id, line })), null, 2)}\n`);
    }
    return rec.result();
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}
