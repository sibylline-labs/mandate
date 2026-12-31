import { describe, expect, test } from "bun:test";
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  computeArgvSha256,
  exportPrivateJwk,
  exportPublicJwk,
  generateP256KeyPair,
  rootRequestDigest,
} from "../packages/core/src/index.js";
import { createMemoryAuthority, createSoftAuthenticator } from "../packages/core/src/testing/index.js";

const BIN = join(process.cwd(), "packages/core/dist/cli/bin.js");

function runNodeCli(
  args: ReadonlyArray<string>,
  env?: Record<string, string>,
): Promise<{ readonly status: number | null; readonly stdout: string; readonly stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn("node", [BIN, ...args], {
      env: { ...process.env, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => { stdout += chunk.toString("utf8"); });
    child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString("utf8"); });
    child.on("error", reject);
    child.on("close", (code) => resolve({ status: code, stdout, stderr }));
  });
}

describe("mandate CLI", () => {
  // admits: boundary-io: spawns compiled Node CLI binary end-to-end across inspect, attenuate, verify, and exec (including argv_sha256 mismatch refusal before child spawn and Tier 2 loopback exec).
  test("verify, inspect, attenuate, and exec (offline + argv_sha256 pinning + Tier 2 online) work as real subprocesses", async () => {
    const scratchBase = join(process.cwd(), "data/scratch");
    mkdirSync(scratchBase, { recursive: true });
    const dir = mkdtempSync(join(scratchBase, "cli-"));
    try {
      const NOW = 1_760_000_000;
      const auth = await createSoftAuthenticator({ rpId: "cli.example", origin: "https://cli.example" });
      const agentKp = await generateP256KeyPair();
      const agentPub = await exportPublicJwk(agentKp.publicKey);
      const agentPriv = await exportPrivateJwk(agentKp.privateKey);

      const cmdArgv = ["node", "-e", "console.log('EXECUTED_OK')"];
      const argvHash = await computeArgvSha256(cmdArgv);

      const rootProof = await auth.signRootProof({
        request_id: "01J00000000000000000000020",
        iat: NOW - 10,
        exp: NOW + 3600,
        max_depth: 1,
        max_uses: 2,
        scopes: [`mandate:exec:run?argv_sha256=${argvHash}`],
        principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
        cnf: { jwk: agentPub },
      });

      const rootPath = join(dir, "root.json");
      const keyPath = join(dir, "agent-key.jwk.json");
      const childPath = join(dir, "child.json");
      const enrolledPath = join(dir, "enrolled.json");
      const strangerPath = join(dir, "stranger.json");
      writeFileSync(enrolledPath, JSON.stringify(auth.publicKeyJwk));
      writeFileSync(strangerPath, JSON.stringify([agentPub]));
      writeFileSync(rootPath, JSON.stringify(rootProof, null, 2));
      writeFileSync(keyPath, JSON.stringify(agentPriv, null, 2));

      // 1. inspect renders plain-English scope
      const insp = await runNodeCli(["inspect", rootPath]);
      expect(insp.status).toBe(0);
      expect(insp.stdout).toContain(`Execute pinned command ${argvHash}`);

      // 2. attenuate creates child proof
      const att = await runNodeCli([
        "attenuate",
        "--proof",
        rootPath,
        "--key",
        keyPath,
        "--scope",
        `mandate:exec:run?argv_sha256=${argvHash}`,
        "--exp",
        String(NOW + 600),
        "--max-depth",
        "0",
        "--max-uses",
        "1",
        "--now",
        String(NOW),
        "--out",
        childPath,
      ]);
      expect(att.status).toBe(0);

      // 3. verify child proof succeeds with matching scope and fails on wrong rp-id
      const verOk = await runNodeCli([
        "verify",
        childPath,
        "--rp-id",
        "cli.example",
        "--enrolled-key",
        enrolledPath,
        "--now",
        String(NOW),
        "--scope",
        `mandate:exec:run?argv_sha256=${argvHash}`,
        "--json",
      ]);
      expect(verOk.status).toBe(0);
      expect((JSON.parse(verOk.stdout) as { ok: boolean }).ok).toBe(true);

      const verBadRp = await runNodeCli(["verify", childPath, "--enrolled-key", enrolledPath, "--rp-id", "wrong.example", "--now", String(NOW)]);
      expect(verBadRp.status).toBe(1);

      // 4. exec succeeds when command matches pinned argv_sha256
      const execOk = await runNodeCli([
        "exec",
        "--proof",
        childPath,
        "--rp-id",
        "cli.example",
        "--enrolled-key",
        enrolledPath,
        "--now",
        String(NOW),
        "--scope",
        "mandate:exec:run",
        "--",
        ...cmdArgv,
      ]);
      expect(execOk.status).toBe(0);
      expect(execOk.stdout.trim()).toBe("EXECUTED_OK");

      // 5. exec refuses BEFORE spawning when command arguments differ
      const markerPath = join(dir, "must-not-exist");
      const execTampered = await runNodeCli([
        "exec",
        "--proof",
        childPath,
        "--rp-id",
        "cli.example",
        "--enrolled-key",
        enrolledPath,
        "--now",
        String(NOW),
        "--scope",
        "mandate:exec:run",
        "--",
        "node",
        "-e",
        `require('fs').writeFileSync(${JSON.stringify(markerPath)}, 'pwn')`,
      ]);
      expect(execTampered.status).toBe(1);
      expect(() => readFileSync(markerPath)).toThrow();

      // 5b. neither command trusts a root key until it is named: by a key file, a list of keys, or the explicit opt-out
      const gated = (flags: ReadonlyArray<string>) => [
        ["verify", childPath, "--now", String(NOW), ...flags],
        ["exec", "--proof", childPath, "--now", String(NOW), "--scope", "mandate:exec:run", ...flags, "--", ...cmdArgv],
      ];
      const outcomes: ReadonlyArray<readonly [ReadonlyArray<string>, number, string]> = [
        [[], 1, "root_key_not_enrolled"],
        [["--enrolled-key", strangerPath], 1, "root_key_not_enrolled"],
        [["--enrolled-key", strangerPath, "--enrolled-key", enrolledPath], 0, ""],
        [["--allow-unenrolled-root"], 0, ""],
        [["--allow-unenrolled-root", "--enrolled-key", enrolledPath], 2, "not both"],
        [["--enrolled-key", keyPath], 2, "no private d"],
        [["--enrolled-key", join(dir, "absent.json")], 2, "invalid_public_key"],
      ];
      for (const [flags, status, message] of outcomes) {
        for (const res of await Promise.all(gated(flags).map((args) => runNodeCli(args)))) {
          expect(res.status).toBe(status);
          expect(res.stderr).toContain(message);
        }
      }

      // 6. Tier 2 online exec over real loopback HTTP using --handle-env (never argv)
      const authority = createMemoryAuthority({ now: () => NOW });
      authority.registerPasskey(auth.credentialId, auth.publicKeyJwk);
      const t2Req = {
        request_id: "01J00000000000000000000021",
        iat: NOW - 5,
        exp: NOW + 600,
        max_depth: 0,
        max_uses: 1,
        scopes: [`mandate:exec:run?argv_sha256=${argvHash}`],
        principal: { _tag: "member" as const, member_id: "mem_01J00000000000000000000001" },
      };
      const t2Minted = await authority.mintRoot({
        request: t2Req,
        assertion: await auth.signChallengeContract(await rootRequestDigest(t2Req)),
      });
      if (t2Minted._tag !== "minted") throw new Error("mint failed");

      const server = Bun.serve({
        port: 0,
        hostname: "127.0.0.1",
        async fetch(req) {
          if (new URL(req.url).pathname === "/v1/mandates/use" && req.method === "POST") {
            const body = (await req.json()) as { handle: string; session: string; scope: string };
            const res = await authority.use(body);
            return res._tag === "refused" ? Response.json({ code: res.code }, { status: 403 }) : Response.json(res);
          }
          return new Response(null, { status: 404 });
        },
      });
      try {
        const onlineOk = await runNodeCli(
          [
            "exec",
            "--authority",
            `http://127.0.0.1:${server.port}`,
            "--allow-insecure-http",
            "--handle-env",
            "TEST_MND_HANDLE",
            "--session",
            "ses_cli",
            "--scope",
            "mandate:exec:run",
            "--",
            ...cmdArgv,
          ],
          { TEST_MND_HANDLE: t2Minted.handle },
        );
        expect(onlineOk.status).toBe(0);
        expect(onlineOk.stdout.trim()).toBe("EXECUTED_OK");

        // Second call hits max_uses=1 -> exhausted (exit 1)
        const onlineExhausted = await runNodeCli(
          [
            "exec",
            "--authority",
            `http://127.0.0.1:${server.port}`,
            "--allow-insecure-http",
            "--handle-env",
            "TEST_MND_HANDLE",
            "--session",
            "ses_cli",
            "--scope",
            "mandate:exec:run",
            "--",
            ...cmdArgv,
          ],
          { TEST_MND_HANDLE: t2Minted.handle },
        );
        expect(onlineExhausted.status).toBe(1);
      } finally {
        server.stop(true);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
