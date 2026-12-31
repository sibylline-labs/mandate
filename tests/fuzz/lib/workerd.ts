/** Start the shared fuzz Worker in a real `workerd` process, with SQLite Durable Objects persisted to disk. */

import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import type { Subprocess } from "bun";

const ENTRY = join(import.meta.dir, "../runtime/worker.mjs");
const SCRATCH = join(process.cwd(), "data/scratch/fuzz");

function freePort(): number {
  const probe = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response() });
  const { port } = probe;
  probe.stop(true);
  if (port === undefined) throw new Error("no free port");
  return port;
}

const capnp = (port: number, dir: string): string => `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "main", worker = .main),
    (name = "objects", disk = (path = ${JSON.stringify(join(dir, "objects"))}, writable = true)),
    (name = "internet", network = (allow = ["private"])),
  ],
  sockets = [(name = "http", address = "127.0.0.1:${port}", http = (), service = "main")],
);
const main :Workerd.Worker = (
  modules = [(name = "worker.mjs", esModule = embed "worker.mjs")],
  compatibilityDate = "2026-10-01",
  bindings = [
    (name = "LEDGER", durableObjectNamespace = "Ledger"),
    (name = "HOLDS", durableObjectNamespace = "Holds"),
  ],
  durableObjectNamespaces = [
    (className = "Ledger", uniqueKey = "fuzz-ledger", enableSql = true),
    (className = "Holds", uniqueKey = "fuzz-holds", enableSql = true),
  ],
  durableObjectStorage = (localDisk = "objects"),
);
`;

export interface WorkerdServer {
  readonly url: string;
  readonly pid: () => number;
  readonly post: <T>(path: string, body: unknown) => Promise<T>;
  /** SIGKILL the process and start a new one on the same port and disk. */
  readonly crash: () => Promise<void>;
  readonly stop: () => Promise<void>;
}

export async function startWorkerd(name: string): Promise<WorkerdServer> {
  const dir = join(SCRATCH, `${name}-${process.pid}`);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(join(dir, "objects"), { recursive: true });
  const bundled = await Bun.build({
    entrypoints: [ENTRY],
    outdir: dir,
    naming: "worker.mjs",
    target: "browser",
    format: "esm",
    external: ["cloudflare:workers"],
  });
  if (!bundled.success) throw new Error(bundled.logs.join("\n"));

  const port = freePort();
  writeFileSync(join(dir, "workerd.capnp"), capnp(port, dir));
  const { default: bin } = createRequire(import.meta.url)("workerd") as { readonly default: string };
  const url = `http://127.0.0.1:${port}`;
  let server: Subprocess;

  const boot = async (): Promise<void> => {
    server = Bun.spawn([bin, "serve", join(dir, "workerd.capnp")], { stdout: "ignore", stderr: Bun.file(join(dir, "stderr.log")) });
    for (let attempt = 0; ; attempt += 1) {
      if (await fetch(url).then((res) => res.ok, () => false)) return;
      if (attempt >= 200 || server.exitCode !== null) throw new Error(`workerd did not start (exit ${server.exitCode}): ${readFileSync(join(dir, "stderr.log"), "utf8").slice(-500)}`);
      await Bun.sleep(50);
    }
  };
  const kill = async (): Promise<void> => {
    server.kill("SIGKILL");
    await server.exited;
  };

  await boot();
  return {
    url,
    pid: () => server.pid,
    post: async <T>(path: string, body: unknown): Promise<T> => {
      const res = await fetch(`${url}${path}`, { method: "POST", body: JSON.stringify(body) });
      if (!res.ok) throw new Error(`workerd ${path}: HTTP ${res.status} ${(await res.text()).slice(0, 300)}`);
      return (await res.json()) as T;
    },
    crash: async () => {
      await kill();
      await boot();
    },
    stop: async () => {
      await kill();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}
