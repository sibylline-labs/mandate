/**
 * Standalone Git Commit & Push Guard example (< 5 minutes, zero external accounts).
 *
 * Exercises a real scratch git repository configured with `./hooks/pre-push`
 * plus the installed `mandate` CLI (`inspect`, `attenuate`, `verify`, `exec`):
 *  1. `git push` without MANDATE_PROOF -> blocked (exit 1, remote unchanged)
 *  2. Passkey signs root Mandate (`mandate:git:push?repo=github:acme/payments`)
 *     + `mandate inspect` renders human-readable scope sentence
 *  3. `mandate attenuate` narrows root to `branch=release` + `mandate verify` passes
 *  4. `git push origin release` with child proof -> allowed (exit 0, ref lands)
 *  5. `git push origin main` with `release`-only proof -> blocked (`not_covered`)
 *  6. `git push origin release` with 1-byte tampered proof -> blocked (`invalid_signature`)
 *  7. `mandate exec` pins canonical `argv_sha256` (`git rev-parse --short HEAD` passes,
 *     substituted `git status --short` fails closed)
 *  8. `git push origin release` with a root from an unenrolled passkey -> blocked (`root_key_not_enrolled`)
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  base64UrlDecode,
  base64UrlEncode,
  computeArgvSha256,
  exportPrivateJwk,
  exportPublicJwk,
  generateP256KeyPair,
} from "@sibylline-labs/mandate";
import { createSoftAuthenticator } from "@sibylline-labs/mandate/testing";

const exampleDir = dirname(fileURLToPath(import.meta.url));
const hooksDir = join(exampleDir, "hooks");
const mandateBin = join(exampleDir, "node_modules", ".bin", "mandate");
const now = () => Math.floor(Date.now() / 1000);
const RP_ID = "git.example";
const ORIGIN = `https://${RP_ID}`;
const REPO = "github:acme/payments";

function runCmd(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, { encoding: "utf8", ...opts });
  if (res.error) throw res.error;
  return res;
}

function tamperLastByte(base64url) {
  const bytes = base64UrlDecode(base64url);
  assert.ok(bytes && bytes.length > 0, "expected canonical base64url signature");
  bytes[bytes.length - 1] ^= 0x01;
  return base64UrlEncode(bytes);
}

async function main() {
  console.log("=== Mandate Git Push Guard & CLI exec Quickstart ===\n");

  const baseRoot = process.env.MANDATE_DEMO_DIR ?? tmpdir();
  mkdirSync(baseRoot, { recursive: true });
  const scratch = mkdtempSync(join(baseRoot, "mandate-git-guard-"));
  const remoteDir = join(scratch, "remote.git");
  const workDir = join(scratch, "work");
  mkdirSync(workDir, { recursive: true });

  try {
    // Initialize scratch bare remote and working repository pointing at static ./hooks
    assert.equal(runCmd("git", ["init", "--bare", "-q", remoteDir], { cwd: scratch }).status, 0);
    assert.equal(runCmd("git", ["init", "-q", "-b", "release"], { cwd: workDir }).status, 0);
    assert.equal(runCmd("git", ["config", "user.email", "demo@example.com"], { cwd: workDir }).status, 0);
    assert.equal(runCmd("git", ["config", "user.name", "Mandate Demo"], { cwd: workDir }).status, 0);
    assert.equal(runCmd("git", ["config", "core.hooksPath", hooksDir], { cwd: workDir }).status, 0);
    assert.equal(runCmd("git", ["remote", "add", "origin", remoteDir], { cwd: workDir }).status, 0);

    writeFileSync(join(workDir, "release.txt"), "release artifact v1\n", "utf8");
    assert.equal(runCmd("git", ["add", "release.txt"], { cwd: workDir }).status, 0);
    assert.equal(runCmd("git", ["commit", "-q", "-m", "feat: cut release"], { cwd: workDir }).status, 0);
    assert.equal(runCmd("git", ["branch", "main"], { cwd: workDir }).status, 0);

    // The passkeys allowed to approve pushes. In production, your enrolment flow writes this file.
    const passkey = await createSoftAuthenticator({ rpId: RP_ID, origin: ORIGIN });
    const enrolledKeysPath = join(scratch, "enrolled-keys.json");
    writeFileSync(enrolledKeysPath, JSON.stringify([passkey.publicKeyJwk], null, 2), "utf8");

    const baseEnv = {
      ...process.env,
      MANDATE_REPO: REPO,
      MANDATE_RP_ID: RP_ID,
      MANDATE_ORIGIN: ORIGIN,
      MANDATE_ENROLLED_KEYS: enrolledKeysPath,
    };
    delete baseEnv.MANDATE_PROOF;

    // 1. Push without MANDATE_PROOF -> blocked by real pre-push hook
    const noProofPush = runCmd("git", ["push", "origin", "release"], { cwd: workDir, env: baseEnv });
    assert.equal(noProofPush.status, 1);
    assert.match(noProofPush.stderr, /missing_mandate/);
    assert.equal(runCmd("git", ["--git-dir", remoteDir, "show-ref"]).stdout.trim(), "");
    console.log("[1] git push origin release without MANDATE_PROOF -> blocked (missing_mandate, remote=0 refs)");

    // 2. Human passkey signs root Mandate; agent inspects via installed `mandate inspect` CLI
    const agentKey = await generateP256KeyPair();
    const agentPub = await exportPublicJwk(agentKey.publicKey);
    const agentPriv = await exportPrivateJwk(agentKey.privateKey);
    const issuedAt = now();
    const rootProof = await passkey.signRootProof({
      request_id: "req_git_root_01",
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000003" },
      scopes: [`mandate:git:push?repo=${REPO}`],
      iat: issuedAt,
      exp: issuedAt + 3600,
      max_depth: 1,
      max_uses: 3,
      cnf: { jwk: agentPub },
    });

    const rootProofPath = join(scratch, "root-proof.json");
    const agentKeyPath = join(scratch, "agent-key.jwk.json");
    const childProofPath = join(scratch, "child-proof.json");
    writeFileSync(rootProofPath, JSON.stringify(rootProof, null, 2), "utf8");
    writeFileSync(agentKeyPath, JSON.stringify(agentPriv, null, 2), "utf8");

    const inspected = runCmd(mandateBin, ["inspect", rootProofPath], { cwd: exampleDir });
    assert.equal(inspected.status, 0);
    assert.match(inspected.stdout, /Push commits to github:acme\/payments/);
    console.log("[2] mandate inspect root-proof.json -> Push commits to github:acme/payments");

    // 3. Attenuate to `branch=release` using the installed `mandate attenuate` CLI and verify
    const releaseScope = `mandate:git:push?branch=release&repo=${REPO}`;
    const attenuated = runCmd(
      mandateBin,
      [
        "attenuate",
        "--proof", rootProofPath,
        "--key", agentKeyPath,
        "--scope", releaseScope,
        "--exp", String(now() + 1800),
        "--max-depth", "0",
        "--max-uses", "2",
        "--out", childProofPath,
      ],
      { cwd: exampleDir },
    );
    assert.equal(attenuated.status, 0);

    const verified = runCmd(
      mandateBin,
      ["verify", childProofPath, "--enrolled-key", enrolledKeysPath, "--rp-id", RP_ID, "--origin", ORIGIN, "--scope", releaseScope],
      { cwd: exampleDir },
    );
    assert.equal(verified.status, 0);
    console.log("[3] mandate attenuate + mandate verify -> depth=1 child proof for branch=release");

    // 4. Push `release` with attenuated proof -> pre-push hook allows and remote ref updates
    const allowedPush = runCmd("git", ["push", "origin", "release"], {
      cwd: workDir,
      env: { ...baseEnv, MANDATE_PROOF: childProofPath },
    });
    assert.equal(allowedPush.status, 0);
    const remoteRefs = runCmd("git", ["--git-dir", remoteDir, "show-ref"]).stdout;
    assert.match(remoteRefs, /refs\/heads\/release/);
    console.log("[4] git push origin release with child proof -> allowed (refs/heads/release landed)");

    // 5. Push `main` with `release`-only proof -> pre-push hook refuses (`not_covered`)
    const wrongBranchPush = runCmd("git", ["push", "origin", "main"], {
      cwd: workDir,
      env: { ...baseEnv, MANDATE_PROOF: childProofPath },
    });
    assert.equal(wrongBranchPush.status, 1);
    assert.match(wrongBranchPush.stderr, /not_covered/);
    assert.doesNotMatch(runCmd("git", ["--git-dir", remoteDir, "show-ref"]).stdout, /refs\/heads\/main/);
    console.log("[5] git push origin main with release-only proof -> blocked (not_covered)");

    // 6. New commit on `release` with a 1-byte tampered proof -> pre-push hook refuses (`invalid_signature`)
    writeFileSync(join(workDir, "release.txt"), "release artifact v2\n", "utf8");
    assert.equal(runCmd("git", ["add", "release.txt"], { cwd: workDir }).status, 0);
    assert.equal(runCmd("git", ["commit", "-q", "-m", "chore: patch release"], { cwd: workDir }).status, 0);

    const tampered = structuredClone(rootProof);
    tampered.root.webauthn.signature = tamperLastByte(tampered.root.webauthn.signature);
    const tamperedPath = join(scratch, "tampered-proof.json");
    writeFileSync(tamperedPath, JSON.stringify(tampered, null, 2), "utf8");
    const tamperedPush = runCmd("git", ["push", "origin", "release"], {
      cwd: workDir,
      env: { ...baseEnv, MANDATE_PROOF: tamperedPath },
    });
    assert.equal(tamperedPush.status, 1);
    assert.match(tamperedPush.stderr, /invalid_signature/);
    console.log("[6] git push with 1-byte tampered proof -> blocked (invalid_signature)");

    // 7. `mandate exec` with canonical `argv_sha256` command pinning
    const pinnedArgv = ["git", "-C", workDir, "rev-parse", "--short", "HEAD"];
    const argvHash = await computeArgvSha256(pinnedArgv);
    const execIat = now();
    const execProof = await passkey.signRootProof({
      request_id: "req_git_exec_01",
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000003" },
      scopes: [`mandate:exec:run?argv_sha256=${argvHash}`],
      iat: execIat,
      exp: execIat + 1800,
      max_depth: 0,
      max_uses: 1,
    });
    const execProofPath = join(scratch, "exec-proof.json");
    writeFileSync(execProofPath, JSON.stringify(execProof, null, 2), "utf8");

    const execOk = runCmd(
      mandateBin,
      ["exec", "--proof", execProofPath, "--enrolled-key", enrolledKeysPath, "--rp-id", RP_ID, "--origin", ORIGIN, "--scope", "mandate:exec:run", "--", ...pinnedArgv],
      { cwd: exampleDir },
    );
    assert.equal(execOk.status, 0);
    assert.ok(execOk.stdout.trim().length >= 7);
    console.log("[7a] mandate exec pinned git rev-parse -> exit 0");

    const execDenied = runCmd(
      mandateBin,
      ["exec", "--proof", execProofPath, "--enrolled-key", enrolledKeysPath, "--rp-id", RP_ID, "--origin", ORIGIN, "--scope", "mandate:exec:run", "--", "git", "-C", workDir, "status", "--short"],
      { cwd: exampleDir },
    );
    assert.equal(execDenied.status, 1);
    assert.match(execDenied.stderr, /not_covered/);
    console.log("[7b] mandate exec substituted command (git status) -> blocked (not_covered)");

    // 8. A valid root for the same scope, signed by a passkey nobody enrolled
    const stranger = await createSoftAuthenticator({ rpId: RP_ID, origin: ORIGIN });
    const strangerPath = join(scratch, "stranger-proof.json");
    writeFileSync(strangerPath, JSON.stringify(await stranger.signRootProof(rootProof.root.request), null, 2), "utf8");
    const strangerPush = runCmd("git", ["push", "origin", "release"], {
      cwd: workDir,
      env: { ...baseEnv, MANDATE_PROOF: strangerPath },
    });
    assert.equal(strangerPush.status, 1);
    assert.match(strangerPush.stderr, /root_key_not_enrolled/);
    console.log("[8] git push with a self-signed root from an unenrolled passkey -> blocked (root_key_not_enrolled)");

    console.log("\nALL GIT COMMIT GUARD CHECKS PASSED.");
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

await main();
