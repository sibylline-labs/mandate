/** `--enrolled-key <file>` and `--allow-unenrolled-root`: whose passkey may sign the root of a proof. */

import { normalizeP256PublicJwk, type P256PublicJwk, type RootKeyPolicy } from "../core/index.js";
import { boolFlag, strListFlag, type ParsedCliArgs } from "./args.js";
import { readJsonFile } from "./format.js";

export const ROOT_KEY_FLAGS = {
  "enrolled-key": { type: "string", multiple: true },
  "allow-unenrolled-root": { type: "boolean" },
} as const;

export const ROOT_KEY_USAGE = "(--enrolled-key <pub-jwk.json> [--enrolled-key ...] | --allow-unenrolled-root)";

/** Read the policy from flags. Each file holds one public JWK or a list; a file with anything else is an error. */
export function readRootKeyPolicy(
  parsed: ParsedCliArgs,
): { readonly ok: true; readonly policy: RootKeyPolicy } | { readonly ok: false; readonly error: string } {
  const files = strListFlag(parsed, "enrolled-key");
  const allowAny = boolFlag(parsed, "allow-unenrolled-root");
  if (files.length === 0) return { ok: true, policy: allowAny ? { allowUnenrolledRoot: true } : {} };
  if (allowAny) return { ok: false, error: "Use --enrolled-key or --allow-unenrolled-root, not both" };

  const enrolledRootKeys: Array<P256PublicJwk> = [];
  for (const file of files) {
    const loaded = readJsonFile(file);
    if (!loaded.ok) return { ok: false, error: loaded.error };
    for (const raw of Array.isArray(loaded.data) ? (loaded.data as ReadonlyArray<unknown>) : [loaded.data]) {
      const key = normalizeP256PublicJwk(raw);
      if (key === null) return { ok: false, error: "--enrolled-key must hold P-256 public JWKs (no private d)" };
      enrolledRootKeys.push(key);
    }
  }
  return { ok: true, policy: { enrolledRootKeys } };
}
