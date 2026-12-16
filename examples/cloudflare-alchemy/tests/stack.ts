/**
 * Runs the real `alchemy.run.ts` under `alchemy dev` (local workerd, no Cloudflare account)
 * in a private state directory, with keys from `scripts/keygen.ts`.
 */
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface Stack {
  readonly url: string;
  readonly env: Readonly<Record<string, string>>;
  readonly stop: () => Promise<void>;
}

const ROOT = join(import.meta.dir, "..");

export async function startStack(name: string, edit: (env: Record<string, string>) => void = () => {}): Promise<Stack> {
  const dir = join(ROOT, ".alchemy", `test-${name}-${process.pid}`);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  const envFile = join(dir, ".env");
  const keygen = spawnSync("bun", ["scripts/keygen.ts", envFile], { cwd: ROOT, encoding: "utf8" });
  if (keygen.status !== 0) throw new Error(`keygen failed: ${keygen.stderr}`);
  const env = Object.fromEntries(readFileSync(envFile, "utf8").trim().split("\n").map((l) => l.split(/=(.*)/s).slice(0, 2) as [string, string]));
  edit(env);
  writeFileSync(envFile, Object.entries(env).map(([k, v]) => `${k}=${v}`).join("\n") + "\n", { mode: 0o600 });

  const child = spawn("bun", ["node_modules/alchemy/bin/cli.js", "dev", "--no-input", "--stage", `test-${name}`, "--env-file", envFile], {
    cwd: ROOT,
    detached: true,
    env: { ...process.env, ALCHEMY_DIR: dir, DO_NOT_TRACK: "1" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let log = "";
  const url = await new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`alchemy dev did not start:\n${log}`)), 60_000);
    const onData = (chunk: Buffer) => {
      log += chunk.toString();
      const ready = /ready at (http:\/\/localhost:\d+)/.exec(log);
      if (ready) {
        clearTimeout(timer);
        resolve(ready[1]!);
      } else if (/run failed/.test(log)) {
        clearTimeout(timer);
        reject(new Error(`alchemy dev failed:\n${log}`));
      }
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
  });
  const stop = async () => {
    const exited = new Promise((r) => child.once("exit", r));
    try {
      process.kill(-child.pid!, "SIGTERM");
    } catch {}
    await Promise.race([exited, new Promise((r) => setTimeout(r, 5000))]);
    rmSync(dir, { recursive: true, force: true });
  };
  return { url, env, stop };
}
