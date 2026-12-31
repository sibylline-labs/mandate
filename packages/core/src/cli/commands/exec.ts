/**
 * `mandate exec --scope <scope> -- <cmd> [args...]` — gate subprocess execution
 * with canonical `argv_sha256` pinning before spawning `<cmd>` (`shell: false`).
 *
 * Supports Tier 1 offline (`--proof <file>`) and Tier 2 online (`--authority <url>
 * --handle-env <ENV> --session <id>`). Never accepts a bearer handle directly on
 * CLI argv so process listings never expose it.
 */

import { spawnSync } from "node:child_process";
import {
  AuthorityClientError,
  computeArgvSha256,
  createAuthorityClient,
  MANDATE_REGISTRY,
  parseScope,
  printScope,
  verifyOfflineProof,
} from "../../core/index.js";
import { boolFlag, intFlag, parseCliArgs, strFlag } from "../args.js";
import { printError, readJsonFile, type CliIo } from "../format.js";
import { readRootKeyPolicy, ROOT_KEY_FLAGS, ROOT_KEY_USAGE } from "../root-keys.js";

const EXEC_FLAGS = {
  proof: { type: "string" },
  authority: { type: "string" },
  "handle-env": { type: "string" },
  "token-env": { type: "string" },
  session: { type: "string" },
  scope: { type: "string" },
  "rp-id": { type: "string" },
  origin: { type: "string" },
  now: { type: "string" },
  "allow-insecure-http": { type: "boolean" },
  ...ROOT_KEY_FLAGS,
  json: { type: "boolean" },
} as const;

export async function bindArgvSha256Scope(
  rawScope: string,
  argv: ReadonlyArray<string>,
): Promise<{ readonly ok: true; readonly scope: string; readonly argvSha256: string } | { readonly ok: false; readonly code: string; readonly detail: string }> {
  const argvSha256 = await computeArgvSha256(argv);
  const replaced = rawScope.replaceAll("{argv_sha256}", argvSha256);
  const parsed = parseScope(replaced);
  if (parsed === null) {
    return { ok: false, code: "scope_unregistered", detail: "Malformed --scope literal" };
  }

  const existing = parsed.params.find(([k]) => k === "argv_sha256");
  if (existing !== undefined) {
    if (existing[1] !== argvSha256) {
      return {
        ok: false,
        code: "argv_sha256_mismatch",
        detail: `Command argv_sha256 (${argvSha256}) does not match pinned scope value (${existing[1]})`,
      };
    }
    return { ok: true, scope: printScope(parsed), argvSha256 };
  }

  const verb = `${parsed.domain}:${parsed.action}`;
  const entry = Object.hasOwn(MANDATE_REGISTRY, verb) ? MANDATE_REGISTRY[verb] : undefined;
  const nextParams: Array<readonly [string, string]> =
    entry !== undefined && Object.hasOwn(entry.params, "argv_sha256")
      ? [...parsed.params, ["argv_sha256", argvSha256]]
      : [...parsed.params];

  return { ok: true, scope: printScope({ ...parsed, params: nextParams }), argvSha256 };
}

export async function runExec(argv: ReadonlyArray<string>, io: CliIo): Promise<number> {
  const args = parseCliArgs(argv, EXEC_FLAGS);
  if (!args.ok) {
    io.stderr(`Usage error: ${args.message}`);
    return 2;
  }
  const { parsed } = args;
  const json = boolFlag(parsed, "json");
  const scopeRaw = strFlag(parsed, "scope");
  const cmdArgv = parsed.passthrough;

  if (!scopeRaw || cmdArgv.length === 0) {
    io.stderr(
      `Usage: mandate exec (--proof <file> ${ROOT_KEY_USAGE} | --authority <url> --handle-env <ENV> --session <id>) --scope <scope> -- <cmd> [args...]`,
    );
    return 2;
  }

  const pinned = await bindArgvSha256Scope(scopeRaw, cmdArgv);
  if (!pinned.ok) {
    printError(io, pinned.code, pinned.detail, json);
    return 1;
  }

  const proofPath = strFlag(parsed, "proof");
  const authorityUrl = strFlag(parsed, "authority");
  if ((proofPath === undefined) === (authorityUrl === undefined)) {
    printError(io, "invalid_structure", "Specify exactly one of --proof <file> or --authority <url>", json);
    return 2;
  }

  const rootKeys = readRootKeyPolicy(parsed);
  if (!rootKeys.ok) {
    printError(io, "invalid_public_key", rootKeys.error, json);
    return 2;
  }
  if (proofPath === undefined && rootKeys.policy.enrolledRootKeys !== undefined) {
    printError(io, "invalid_structure", "--enrolled-key applies only to --proof; the Authority checks its own passkeys", json);
    return 2;
  }

  if (proofPath !== undefined) {
    const now = intFlag(parsed, "now");
    if (now !== undefined && Number.isNaN(now)) {
      printError(io, "invalid_structure", "--now must be a non-negative integer", json);
      return 2;
    }
    const loaded = readJsonFile(proofPath);
    if (!loaded.ok) {
      printError(io, "invalid_format", loaded.error, json);
      return 2;
    }
    const rpId = strFlag(parsed, "rp-id");
    const origin = strFlag(parsed, "origin");
    const res = await verifyOfflineProof(loaded.data, {
      requiredScope: pinned.scope,
      ...(rpId !== undefined ? { expectedRpId: rpId } : {}),
      ...(origin !== undefined ? { expectedOrigin: origin } : {}),
      ...(now !== undefined ? { now } : {}),
      ...rootKeys.policy,
    });
    if (!res.ok) {
      printError(io, res.code, res.detail, json);
      return 1;
    }
  } else {
    const handleEnv = strFlag(parsed, "handle-env") ?? "MANDATE_HANDLE";
    const session = strFlag(parsed, "session");
    const handle = io.env[handleEnv];
    if (!handle || !session) {
      printError(io, "unknown_mandate", `Missing mandate handle in env ${handleEnv} or --session`, json);
      return 1;
    }
    const tokenEnv = strFlag(parsed, "token-env");
    const bearerToken = tokenEnv ? io.env[tokenEnv] : undefined;
    try {
      const client = createAuthorityClient({
        baseUrl: authorityUrl!,
        ...(bearerToken !== undefined ? { bearerToken } : {}),
        allowInsecureHttp: boolFlag(parsed, "allow-insecure-http"),
      });
      const used = await client.use({ handle, session, scope: pinned.scope });
      if (used._tag === "refused") {
        printError(io, used.code, `Authority refused execution (${used.code})`, json, [handle]);
        return 1;
      }
    } catch (err) {
      const code = err instanceof AuthorityClientError ? err.code : "network_error";
      const detail = err instanceof Error ? err.message : "Authority request failed";
      printError(io, code, detail, json, [handle, ...(bearerToken ? [bearerToken] : [])]);
      return 1;
    }
  }

  const [cmd, ...cmdArgs] = cmdArgv as [string, ...Array<string>];
  const child = spawnSync(cmd, cmdArgs, { stdio: "inherit", shell: false });
  if (child.error) {
    printError(io, "invalid_structure", `Failed to execute command: ${child.error.message}`, json);
    return 1;
  }
  return child.status ?? 1;
}
