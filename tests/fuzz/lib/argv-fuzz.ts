/** `mandate exec` must hand the pinned arguments to the program byte for byte, and run nothing else. */

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { computeArgvSha256 } from "../../../packages/core/dist/index.js";
import { forgeRoot, newKey, NOW, ORIGIN, rootRequest, RP_ID } from "./forge.js";
import { createRng, type Rng } from "./prng.js";
import type { Recorder } from "./report.js";

const BIN = join(import.meta.dir, "../../../packages/core/dist/cli/bin.js");
const PIECES = ["", " ", "a", "--", "--json", "--scope=x", "-c", ";", "&&", "|", "$HOME", "$(id)", "`id`", "*", "~", "\\", "\n", "\t", "\r\n", "'", '"', "\u00e9", "e\u0301", "\u202e", "\ud83d\ude00", "%s", "{argv_sha256}", ">x", "../..", "="];

const randomArg = (rng: Rng): string => Array.from({ length: rng.int(0, 4) }, () => rng.pick(PIECES)).join("");

/** A different command that a careless joiner could confuse with the first. */
function disguise(rng: Rng, args: ReadonlyArray<string>): ReadonlyArray<string> {
  const at = rng.int(0, args.length - 1);
  return rng.pick<() => ReadonlyArray<string>>([
    () => [...args, ""],
    () => args.slice(0, -1),
    () => [...args.slice(0, at), `${args[at]} `, ...args.slice(at + 1)],
    () => [args.join(" ")],
    () => [...args.slice(0, at), ...args[at]!.split(/(?=.)/u), "", ...args.slice(at + 1)],
    () => [...args.slice(0, at), args[at]!.normalize("NFC") === args[at] ? `${args[at]}\u200b` : args[at]!.normalize("NFC"), ...args.slice(at + 1)],
  ])();
}

export async function fuzzExec(rec: Recorder, start: number, count: number): Promise<void> {
  const scratch = join(process.cwd(), "data/scratch/fuzz");
  mkdirSync(scratch, { recursive: true });
  const dir = mkdtempSync(join(scratch, "argv-"));
  const holder = await newKey();
  const one = async (seed: number): Promise<void> => {
    const rng = createRng(seed);
    // `printf '%s\0'` prints each argument followed by a NUL, which no argument can contain.
    const program = ["/usr/bin/printf", "%s\\0"];
    const args = Array.from({ length: rng.int(1, 5) }, () => randomArg(rng));
    const digest = await computeArgvSha256([...program, ...args]);
    const proof = join(dir, `${seed}.json`);
    writeFileSync(proof, JSON.stringify(await forgeRoot(holder, rootRequest({ scopes: [`mandate:exec:run?argv_sha256=${digest}`] }))));
    const run = async (argv: ReadonlyArray<string>, scope: string): Promise<{ readonly out: string; readonly exit: number }> => {
      const proc = Bun.spawn(["node", BIN, "exec", "--proof", proof, "--rp-id", RP_ID, "--origin", ORIGIN, "--allow-unenrolled-root", "--now", String(NOW), "--scope", scope, "--", ...program, ...argv], { stdout: "pipe", stderr: "pipe" });
      const [out, exit] = await Promise.all([new Response(proc.stdout).text(), proc.exited]);
      return { out, exit };
    };
    const pinned = `mandate:exec:run?argv_sha256=${digest}`;
    const same = await run(args, rng.pick([pinned, "mandate:exec:run", "mandate:exec:run?argv_sha256={argv_sha256}"]));
    rec.check(same.exit === 0 && same.out === args.map((a) => `${a}\0`).join(""), "exec-exact", seed, () => `${JSON.stringify(args)} printed ${JSON.stringify(same.out)} (exit ${same.exit})`);
    const other = disguise(rng, args);
    if (JSON.stringify(other) === JSON.stringify(args)) return;
    const changed = await run(other, rng.pick([pinned, "mandate:exec:run"]));
    rec.check(changed.exit === 1 && changed.out === "", "exec-refuses-other", seed, () => `${JSON.stringify(other)} ran under the pin of ${JSON.stringify(args)}: ${JSON.stringify(changed)}`);
    rec.hit("exec pairs");
  };
  try {
    for (let i = 0; i < count; i += 4) await Promise.all(Array.from({ length: Math.min(4, count - i) }, (_, j) => one(start + i + j)));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
