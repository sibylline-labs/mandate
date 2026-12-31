#!/usr/bin/env node
/**
 * Fail-closed git `pre-push` hook verifying a passkey-signed Mandate proof
 * (`mandate:git:push?branch=<branch>&repo=<repo>`) before allowing commits
 * to reach a remote repository.
 */

import { readFileSync } from "node:fs";
import { verifyOfflineProof } from "@sibylline-labs/mandate";

function readStdinIfPiped() {
  if (process.stdin.isTTY) return "";
  try {
    return readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

function parseTargetBranches(stdinText, envBranch) {
  const branches = [];
  for (const rawLine of stdinText.split("\n")) {
    const line = rawLine.trim();
    if (line.length === 0) continue;
    const parts = line.split(/\s+/);
    const remoteRef = parts[2] ?? parts[0] ?? "";
    if (remoteRef.startsWith("refs/heads/")) {
      branches.push(remoteRef.slice("refs/heads/".length));
    }
  }
  if (branches.length === 0 && typeof envBranch === "string" && envBranch.trim().length > 0) {
    branches.push(envBranch.trim());
  }
  return [...new Set(branches)];
}

async function main() {
  const proofPath = process.env.MANDATE_PROOF;
  const repo = process.env.MANDATE_REPO;
  const rpId = process.env.MANDATE_RP_ID ?? "git.example";
  const origin = process.env.MANDATE_ORIGIN;
  const enrolledKeysPath = process.env.MANDATE_ENROLLED_KEYS;

  if (!proofPath) {
    console.error("FAIL  missing_mandate  — set MANDATE_PROOF to a verified mandate-proof@1 JSON file");
    process.exit(1);
  }
  if (!repo) {
    console.error("FAIL  invalid_structure  — set MANDATE_REPO (for example github:acme/payments)");
    process.exit(1);
  }

  if (!enrolledKeysPath) {
    console.error("FAIL  root_key_not_enrolled  — set MANDATE_ENROLLED_KEYS to a JSON list of the public JWKs allowed to approve pushes");
    process.exit(1);
  }

  let enrolledRootKeys;
  try {
    enrolledRootKeys = JSON.parse(readFileSync(enrolledKeysPath, "utf8"));
  } catch (err) {
    const name = err instanceof Error ? err.name : "Error";
    console.error(`FAIL  root_key_not_enrolled  — unable to read MANDATE_ENROLLED_KEYS (${name})`);
    process.exit(1);
  }

  let proof;
  try {
    proof = JSON.parse(readFileSync(proofPath, "utf8"));
  } catch (err) {
    const name = err instanceof Error ? err.name : "Error";
    console.error(`FAIL  invalid_format  — unable to read MANDATE_PROOF (${name})`);
    process.exit(1);
  }

  const branches = parseTargetBranches(readStdinIfPiped(), process.env.MANDATE_BRANCH);
  if (branches.length === 0) {
    console.error("FAIL  invalid_structure  — no target branch found on pre-push stdin or MANDATE_BRANCH");
    process.exit(1);
  }

  for (const branch of branches) {
    const requiredScope = `mandate:git:push?branch=${branch}&repo=${repo}`;
    const result = await verifyOfflineProof(proof, {
      expectedRpId: rpId,
      ...(origin ? { expectedOrigin: origin } : {}),
      requiredScope,
      enrolledRootKeys,
    });
    if (!result.ok) {
      console.error(`FAIL  ${result.code}  — push to ${repo} (${branch}) blocked: ${result.detail}`);
      process.exit(1);
    }
    console.log(
      `PASS  git-commit-guard  — push to ${repo} (${branch}) authorized (depth=${result.depth}, chain=${result.chainDigest})`,
    );
  }
}

await main();
