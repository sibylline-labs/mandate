/**
 * CLI I/O helpers with strict stdout payload vs stderr diagnostics separation
 * and bearer redaction.
 */

import { readFileSync } from "node:fs";
import { redactSecrets } from "../core/index.js";

export interface CliIo {
  readonly stdout: (line: string) => void;
  readonly stderr: (line: string) => void;
  readonly env: Readonly<Record<string, string | undefined>>;
}

export const defaultCliIo = (): CliIo => ({
  stdout: (line) => process.stdout.write(`${line}\n`),
  stderr: (line) => process.stderr.write(`${line}\n`),
  env: process.env,
});

export function readJsonFile(path: string, secrets: ReadonlyArray<string> = []): { ok: true; data: unknown } | { ok: false; error: string } {
  try {
    const text = readFileSync(path, "utf8");
    return { ok: true, data: JSON.parse(text) as unknown };
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Failed to read JSON file";
    return { ok: false, error: redactSecrets(msg, secrets) };
  }
}

export function printError(io: CliIo, code: string, detail: string, json: boolean, secrets: ReadonlyArray<string> = []): void {
  const safeDetail = redactSecrets(detail, secrets);
  if (json) {
    io.stdout(JSON.stringify({ ok: false, code, detail: safeDetail }, null, 2));
  } else {
    io.stderr(`FAIL  ${code}  — ${safeDetail}`);
  }
}
