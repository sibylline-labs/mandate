/**
 * Thin `mandate` CLI router (`verify`, `inspect`, `attenuate`, `exec`).
 */

import { runAttenuate } from "./commands/attenuate.js";
import { runExec } from "./commands/exec.js";
import { runInspect } from "./commands/inspect.js";
import { runVerify } from "./commands/verify.js";
import { defaultCliIo, type CliIo } from "./format.js";

export const CLI_VERSION = "0.1.0";

export const CLI_USAGE = [
  "Usage: mandate <command> [options]",
  "",
  "Commands:",
  "  verify <file>      Verify a Tier 1 offline proof or Tier 2 MandateStamp",
  "  inspect <file>     Decode a proof or stamp and render scopes in plain English",
  "  attenuate          Sign a monotonically narrowed child link onto a proof",
  "  exec -- <cmd>      Verify a mandate (with argv_sha256 pinning) and execute <cmd>",
  "",
  "Global options:",
  "  --help, -h         Show help",
  "  --version, -V      Show version",
].join("\n");

export async function runCli(argv: ReadonlyArray<string>, io: CliIo = defaultCliIo()): Promise<number> {
  const [sub, ...rest] = argv;
  if (!sub || sub === "help" || sub === "--help" || sub === "-h") {
    io.stdout(CLI_USAGE);
    return 0;
  }
  if (sub === "--version" || sub === "-V" || sub === "version") {
    io.stdout(`mandate ${CLI_VERSION}`);
    return 0;
  }

  switch (sub) {
    case "verify":
      return runVerify(rest, io);
    case "inspect":
      return runInspect(rest, io);
    case "attenuate":
      return runAttenuate(rest, io);
    case "exec":
      return runExec(rest, io);
    default:
      io.stderr(`Unknown command: ${sub}\n${CLI_USAGE}`);
      return 2;
  }
}

export { bindArgvSha256Scope } from "./commands/exec.js";
export type { CliIo } from "./format.js";
