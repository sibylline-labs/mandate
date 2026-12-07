/**
 * `mandate attenuate` — derive and sign a narrower `mandate-link+jws` hop onto
 * a verified `mandate-proof@1` bundle.
 */

import { writeFileSync } from "node:fs";
import {
  attenuateOfflineProof,
  canonicalScope,
  normalizeP256PrivateJwk,
  normalizeP256PublicJwk,
  type MandateOfflineProof,
} from "../../core/index.js";
import { boolFlag, intFlag, parseCliArgs, strFlag, strListFlag } from "../args.js";
import { printError, readJsonFile, type CliIo } from "../format.js";

const ATTENUATE_FLAGS = {
  proof: { type: "string" },
  key: { type: "string" },
  scope: { type: "string", multiple: true },
  exp: { type: "string" },
  "max-depth": { type: "string" },
  "max-uses": { type: "string" },
  "next-jwk": { type: "string" },
  now: { type: "string" },
  out: { type: "string" },
  json: { type: "boolean" },
} as const;

export async function runAttenuate(argv: ReadonlyArray<string>, io: CliIo): Promise<number> {
  const args = parseCliArgs(argv, ATTENUATE_FLAGS);
  if (!args.ok) {
    io.stderr(`Usage error: ${args.message}`);
    return 2;
  }
  const { parsed } = args;
  const json = boolFlag(parsed, "json");
  const proofPath = strFlag(parsed, "proof");
  const keyPath = strFlag(parsed, "key");
  const rawScopes = strListFlag(parsed, "scope");

  if (!proofPath || !keyPath || rawScopes.length === 0) {
    io.stderr(
      "Usage: mandate attenuate --proof <file> --key <private-jwk.json> --scope <scope> [--scope ...] [--exp <epoch>] [--max-depth <n>] [--max-uses <n>] [--next-jwk <pub-jwk.json>] [--now <epoch>] [--out <file>]",
    );
    return 2;
  }

  const scopes: Array<string> = [];
  for (const s of rawScopes) {
    const canon = canonicalScope(s);
    if (canon === null) {
      printError(io, "scope_unregistered", `Invalid scope syntax: ${s}`, json);
      return 1;
    }
    scopes.push(canon);
  }

  const exp = intFlag(parsed, "exp");
  const maxDepth = intFlag(parsed, "max-depth");
  const maxUses = intFlag(parsed, "max-uses");
  const now = intFlag(parsed, "now");
  if ([exp, maxDepth, maxUses, now].some((n) => n !== undefined && Number.isNaN(n))) {
    printError(io, "invalid_structure", "Numeric flags (--exp, --max-depth, --max-uses, --now) must be non-negative integers", json);
    return 2;
  }

  const proofFile = readJsonFile(proofPath);
  if (!proofFile.ok) {
    printError(io, "invalid_format", proofFile.error, json);
    return 2;
  }
  const keyFile = readJsonFile(keyPath);
  if (!keyFile.ok) {
    printError(io, "invalid_public_key", keyFile.error, json);
    return 2;
  }
  const privJwk = normalizeP256PrivateJwk(keyFile.data);
  if (privJwk === null) {
    printError(io, "invalid_public_key", "Key file does not contain a valid P-256 private JWK", json);
    return 1;
  }

  let nextCnf: { readonly jwk: ReturnType<typeof normalizeP256PublicJwk> & object } | undefined;
  const nextJwkPath = strFlag(parsed, "next-jwk");
  if (nextJwkPath !== undefined) {
    const nextFile = readJsonFile(nextJwkPath);
    if (!nextFile.ok) {
      printError(io, "invalid_public_key", nextFile.error, json);
      return 2;
    }
    const pub = normalizeP256PublicJwk(nextFile.data);
    if (pub === null) {
      printError(io, "invalid_public_key", "--next-jwk must be a valid P-256 public JWK (no private d)", json);
      return 1;
    }
    nextCnf = { jwk: pub };
  }

  const res = await attenuateOfflineProof(
    proofFile.data as MandateOfflineProof,
    privJwk,
    {
      scopes,
      ...(exp !== undefined ? { exp } : {}),
      ...(maxDepth !== undefined ? { max_depth: maxDepth } : {}),
      ...(maxUses !== undefined ? { max_uses: maxUses } : {}),
      ...(nextCnf !== undefined ? { cnf: nextCnf } : {}),
    },
    { ...(now !== undefined ? { now } : {}) },
  );

  if (!res.ok) {
    printError(io, res.code, res.detail, json, [privJwk.d]);
    return 1;
  }

  const outPath = strFlag(parsed, "out");
  const serialized = JSON.stringify(res.proof, null, 2);
  if (outPath !== undefined) {
    writeFileSync(outPath, `${serialized}\n`, "utf8");
    if (json) {
      io.stdout(JSON.stringify({ ok: true, out: outPath, linkDigest: res.linkDigest, depth: res.proof.links.length }, null, 2));
    } else {
      io.stdout(`Wrote attenuated proof (depth=${res.proof.links.length}) to ${outPath}`);
    }
  } else {
    io.stdout(serialized);
  }
  return 0;
}
