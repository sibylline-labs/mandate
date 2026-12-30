/**
 * Run `scripts/ci.ts` on a GKE runner pod instead of this machine (maintainers with cluster access):
 * `MANDATE_CI_REMOTE=1 bun scripts/ci.ts [gate flags]`, or
 * `bun scripts/ci-remote.ts [--oneshot | --reuse | --cleanup [--all]] [--size sib-8vcpu] [gate flags]`.
 *
 * The working tree (history, uncommitted and untracked files) is rebuilt in a `batch/v1` Job. `--only`
 * runs share a warm pod keyed by the snapshot; a full run gets its own and deletes it after. Exits with
 * the gates' code (0/1/2), or 75 when something other than a gate failed. The pod is given no credential.
 */
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { lstatSync, readFileSync, readlinkSync, writeSync } from "node:fs";
import { hostname } from "node:os";
import { join, resolve } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { parseCiArgs } from "./ci.js";

type Env = Record<string, string | undefined>;
type Writer = (chunk: string) => void | Promise<void>;

// ── Arguments and targets ───────────────────────────────────────────────────

const RUNNER_SIZES = {
  "sib-2vcpu": { cpu: "1750m", memory: "6400Mi", ephemeral: "60Gi" },
  "sib-4vcpu": { cpu: "3500m", memory: "12800Mi", ephemeral: "120Gi" },
  "sib-8vcpu": { cpu: "7", memory: "25Gi", ephemeral: "250Gi" },
  "sib-16vcpu": { cpu: "14", memory: "50Gi", ephemeral: "500Gi" },
} as const;
type RunnerSize = keyof typeof RUNNER_SIZES;

const DEFAULT_SIZE: RunnerSize = "sib-8vcpu";
const DEFAULT_NAMESPACE = "arc-runners";
const MANAGED_BY = "mandate-ci-remote";
const CHECKOUT_LABEL = "ci-remote/checkout";
const POD_DEADLINE_SECONDS = 1800;
const DEFAULT_DEADLINE_MS = 45 * 60_000;

/** `EX_TEMPFAIL`: the pod failed, so no gate result exists. */
export const CI_INFRA_EXIT = 75;
const LOST_RUN_EXIT = 137;

/** A gate's 0/2 pass through; a signal kill (>= 128, an evicted or OOM-killed pod) is infra; else 1. */
export function ciRemoteExitFor(ciExit: number): number {
  if (ciExit === 0 || ciExit === 2) return ciExit;
  return ciExit >= 128 ? CI_INFRA_EXIT : 1;
}

/** Off inside a pod (it would start pods forever) and in GitHub Actions. */
export function shouldOffloadToRemoteCi(env: Env): boolean {
  if (env.MANDATE_IN_REMOTE_POD === "1" || env.GITHUB_ACTIONS === "true") return false;
  return [env.MANDATE_CI_REMOTE, env.ERIS_CI_REMOTE].some((v) => ["1", "true"].includes((v ?? "").trim().toLowerCase()));
}

interface TargetOverrides {
  readonly context?: string;
  readonly namespace: string;
}

export type CiRemoteArgs =
  | { readonly ok: true; readonly action: "help" }
  | ({ readonly ok: true; readonly action: "cleanup"; readonly all: boolean } & TargetOverrides)
  | ({
      readonly ok: true;
      readonly action: "run";
      readonly size: RunnerSize;
      readonly lifecycle: "oneshot" | "reuse";
      readonly ciArgs: readonly string[];
    } & TargetOverrides)
  | { readonly ok: false; readonly error: string };

const USAGE =
  "usage: bun scripts/ci-remote.ts [--oneshot | --reuse | --cleanup [--all]] [--size <size>] [--context <name>] [--namespace <name>] [--all | --only <gate,...> | --skip <gate,...>]";

const isRunnerSize = (value: string): value is RunnerSize => Object.hasOwn(RUNNER_SIZES, value);

export function parseCiRemoteArgs(argv: readonly string[], env: Env): CiRemoteArgs {
  const valued: Record<string, string | undefined> = {
    "--size": env.MANDATE_CI_REMOTE_SIZE?.trim() || DEFAULT_SIZE,
    "--context": env.MANDATE_CI_KUBE_CONTEXT?.trim() || undefined,
    "--namespace": env.MANDATE_CI_NAMESPACE?.trim() || DEFAULT_NAMESPACE,
  };
  const modes = new Set<string>();
  const ciArgs: string[] = [];
  for (let i = 0; i < argv.length; i += 1) {
    const [flag = "", inline] = (argv[i] ?? "").split(/=(.*)/s, 2);
    if (Object.hasOwn(valued, flag)) {
      const value = (inline ?? argv[(i += 1)] ?? "").trim();
      if (!value || value.startsWith("-")) return { ok: false, error: `${flag} requires a value` };
      valued[flag] = value;
    } else if (["--cleanup", "--oneshot", "--reuse"].includes(argv[i] ?? "")) {
      modes.add(flag);
    } else {
      ciArgs.push(argv[i] ?? "");
    }
  }

  const size = valued["--size"] ?? DEFAULT_SIZE;
  if (!isRunnerSize(size)) return { ok: false, error: `unknown size '${size}' (expected: ${Object.keys(RUNNER_SIZES).join(", ")})` };
  if (modes.size > 1) return { ok: false, error: `${[...modes].join(" and ")} cannot be combined` };
  const target: TargetOverrides = { context: valued["--context"], namespace: valued["--namespace"] ?? DEFAULT_NAMESPACE };

  if (modes.has("--cleanup")) {
    const all = ciArgs.length === 1 && ciArgs[0] === "--all";
    if (ciArgs.length > 0 && !all) return { ok: false, error: "--cleanup cannot be combined with gate flags" };
    return { ok: true, action: "cleanup", all, ...target };
  }
  const parsedCi = parseCiArgs(ciArgs);
  if (!parsedCi.ok) return parsedCi;
  if (parsedCi.kind !== "run") return { ok: true, action: "help" };
  const shared = modes.has("--reuse") || (!modes.has("--oneshot") && (ciArgs[0] ?? "").startsWith("--only"));
  return { ok: true, action: "run", size, lifecycle: shared ? "reuse" : "oneshot", ciArgs, ...target };
}

/**
 * The runner cluster's context and image. This repository is public, so the project and location are not written
 * down here: the context is the only one named `gke_<project>_<location>_ci-runners`, and the image is that project's.
 * `MANDATE_CI_KUBE_CONTEXT` / `--context` and `MANDATE_CI_RUNNER_IMAGE` override them.
 */
export function resolveCluster(
  contexts: readonly string[],
  override: string | undefined,
  image: string | undefined,
): { readonly ok: true; readonly context: string; readonly image: string } | { readonly ok: false; readonly error: string } {
  const matches = override ? [override] : contexts.filter((name) => /^gke_[^_]+_[^_]+_ci-runners$/.test(name));
  const [context] = matches;
  if (context === undefined || matches.length > 1) {
    return { ok: false, error: `found ${matches.length} ci-runners kube contexts, need exactly 1 (set MANDATE_CI_KUBE_CONTEXT)` };
  }
  if (image) return { ok: true, context, image };
  const [, project, region] = /^gke_([^_]+)_([a-z]+-[a-z]+\d+)(?:-[a-z])?_/.exec(context) ?? [];
  if (!project || !region) return { ok: false, error: "cannot derive the runner image from the kube context (set MANDATE_CI_RUNNER_IMAGE)" };
  return { ok: true, context, image: `${region}-docker.pkg.dev/${project}/ci-runners/runner:current` };
}

// ── Workspace snapshot ──────────────────────────────────────────────────────

const SYMLINK_MODE = 0o120000;

interface UntrackedFile {
  readonly path: string;
  /** 0o644, 0o755, or `SYMLINK_MODE` with the link's target as content. */
  readonly mode: number;
  readonly contentB64: string;
}

export interface BootstrapPayload {
  readonly headSha: string;
  /** HEAD's full history: the scrub gate reads every commit and refuses a shallow clone. */
  readonly bundleB64: string;
  readonly worktreePatchB64: string;
  readonly untrackedFiles: readonly UntrackedFile[];
  readonly skipInstall?: boolean;
}

function git(root: string, args: readonly string[]): Buffer {
  const res = spawnSync("git", args, { cwd: root, maxBuffer: 512 * 1024 * 1024 });
  if (res.status !== 0) throw new Error(`git ${args[0]} failed (exit ${res.status}): ${res.error?.message ?? res.stderr.toString().trim()}`);
  return res.stdout;
}

export function resolveSnapshot(root: string): { readonly hash: string; readonly payload: BootstrapPayload } {
  const headSha = git(root, ["rev-parse", "HEAD"]).toString().trim();
  // Pinned so that no user git setting changes the paths, context or line endings the pod applies.
  const pinned = ["--binary", "--full-index", "--no-ext-diff", "--no-textconv", "--no-color", "-U3", "--src-prefix=a/", "--dst-prefix=b/"];
  const worktreePatch = git(root, ["-c", "core.autocrlf=false", "diff", ...pinned, "HEAD"]);
  const untrackedFiles: UntrackedFile[] = [];
  for (const path of git(root, ["ls-files", "--others", "--exclude-standard", "-z"]).toString().split("\0").sort()) {
    const stat = path ? lstatSync(join(root, path), { throwIfNoEntry: false }) : undefined;
    if (!stat?.isFile() && !stat?.isSymbolicLink()) continue;
    const link = stat.isSymbolicLink();
    const mode = link ? SYMLINK_MODE : (stat.mode & 0o111) !== 0 ? 0o755 : 0o644;
    const content = link ? readlinkSync(join(root, path), "buffer") : readFileSync(join(root, path));
    untrackedFiles.push({ path, mode, contentB64: content.toString("base64") });
  }
  const hash = createHash("sha256").update(`${headSha}\n${worktreePatch.length}\n`).update(worktreePatch).update(JSON.stringify(untrackedFiles));
  return {
    hash: hash.digest("hex"),
    payload: {
      headSha,
      bundleB64: git(root, ["bundle", "create", "-q", "-", "HEAD"]).toString("base64"),
      worktreePatchB64: worktreePatch.toString("base64"),
      untrackedFiles,
    },
  };
}

// ── In-pod scripts (`bun -e`; input arrives on stdin, never in the Job spec) ─

/** Pod entrypoint: lives until nothing has touched the heartbeat for `CI_REMOTE_IDLE_SECONDS`. */
const POD_WATCHDOG_JS = `
import { statSync, writeFileSync } from "node:fs";
const idleMs = Number(process.env.CI_REMOTE_IDLE_SECONDS) * 1000;
writeFileSync("/tmp/ci/heartbeat", "");
for (const signal of ["SIGTERM", "SIGINT"]) process.on(signal, () => process.exit(0));
while (Date.now() - statSync("/tmp/ci/heartbeat").mtimeMs <= idleMs) await Bun.sleep(5000);
process.exit(0);
`.trim();

/** Rebuilds the workspace once per pod; a concurrent or repeated call waits for the first and exits 0. */
export const POD_BOOTSTRAP_JS = `
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const payload = JSON.parse(await new Response(Bun.stdin.stream()).text());
const ciRoot = process.env.CI_REMOTE_ROOT ?? "/tmp/ci";
const [workDir, lockDir, doneFile, bundle] = ["work", "bootstrap.lock", "bootstrap.done", "head.bundle"].map((n) => join(ciRoot, n));
const touch = () => writeFileSync(join(ciRoot, "heartbeat"), "");
touch();
setInterval(touch, 15000).unref();

let locked = false;
for (let i = 0; i < 600 && !locked && !existsSync(doneFile); i += 1) {
  try { mkdirSync(lockDir); locked = true; } catch { await Bun.sleep(250); }
}
if (existsSync(doneFile)) process.exit(0);
if (!locked) throw new Error("timed out waiting for bootstrap.lock");

const run = (cmd, args, input) => {
  const res = spawnSync(cmd, args, { cwd: workDir, input, maxBuffer: 128 * 1024 * 1024 });
  if (res.status !== 0) throw new Error(\`\${cmd} \${args[0]} failed (exit \${res.status}): \${String(res.stderr || res.stdout || res.error).trim()}\`);
  return String(res.stdout).trim();
};
try {
  rmSync(workDir, { recursive: true, force: true });
  mkdirSync(workDir);
  writeFileSync(bundle, Buffer.from(payload.bundleB64, "base64"));
  run("git", ["init", "-q"]);
  run("git", ["fetch", "-q", bundle, "HEAD"]);
  run("git", ["checkout", "-q", "-b", "ci-work", "FETCH_HEAD"]);
  if (run("git", ["rev-parse", "HEAD"]) !== payload.headSha) throw new Error("bundle HEAD is not the snapshot HEAD");
  const patch = Buffer.from(payload.worktreePatchB64, "base64");
  if (patch.length > 0) run("git", ["apply", "--binary", "--whitespace=nowarn", "-"], patch);
  for (const file of payload.untrackedFiles) {
    const target = join(workDir, file.path);
    mkdirSync(dirname(target), { recursive: true });
    const content = Buffer.from(file.contentB64, "base64");
    if (file.mode === ${SYMLINK_MODE}) { symlinkSync(content, target); continue; }
    writeFileSync(target, content);
    chmodSync(target, file.mode);
  }
  for (let attempt = 1; !payload.skipInstall; attempt += 1) {
    try { run("bun", ["install", "--frozen-lockfile"]); break; }
    catch (err) { if (attempt === 3) throw err; await Bun.sleep(2000 * attempt); }
  }
  writeFileSync(doneFile, "");
} finally {
  rmSync(lockDir, { recursive: true, force: true });
}
`.trim();

/** Detached runner: `scripts/ci.ts` into append-only logs, then an atomic `<runDir>/exit`. */
const POD_RUNNER_JS = `
import { appendFileSync, openSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const { ciRoot, runDir, ciArgs } = JSON.parse(process.argv[1]);
setInterval(() => writeFileSync(join(ciRoot, "heartbeat"), ""), 15000).unref();
let proc;
for (const signal of ["SIGTERM", "SIGINT"]) process.on(signal, () => proc?.kill("SIGTERM"));
let code = ${LOST_RUN_EXIT};
try {
  proc = Bun.spawn([process.execPath, "scripts/ci.ts", ...ciArgs], {
    cwd: join(ciRoot, "work"),
    env: { ...process.env, MANDATE_IN_REMOTE_POD: "1" },
    stdout: openSync(join(runDir, "out"), "a"),
    stderr: openSync(join(runDir, "err"), "a"),
  });
  code = await proc.exited;
} catch (err) {
  appendFileSync(join(runDir, "err"), \`ci-remote runner: \${err}\\n\`);
}
writeFileSync(join(runDir, "exit.tmp"), String(code));
renameSync(join(runDir, "exit.tmp"), join(runDir, "exit"));
process.exit(code);
`.trim();

/**
 * Starts the runner for `runId` unless it exists, then tails its logs from the given byte offsets.
 * Frames on stdout: `O|E:<next offset>:<base64>`, `H:<seconds>` (keepalive), `X:<exit code>` (last).
 */
export const POD_EXEC_CI_JS = `
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync, renameSync, writeFileSync, writeSync } from "node:fs";
import { join } from "node:path";
const req = JSON.parse(process.argv[1]);
const runnerJs = await new Response(Bun.stdin.stream()).text();
const ciRoot = process.env.CI_REMOTE_ROOT ?? "/tmp/ci";
const runDir = join(ciRoot, "runs", req.runId);
const [pidFile, exitFile] = ["pid", "exit"].map((n) => join(runDir, n));
const offsets = { O: req.outOffset, E: req.errOffset };

const emit = (line) => {
  const buf = Buffer.from(line + "\\n");
  for (let off = 0; off < buf.length; ) {
    try { off += writeSync(1, buf, off); }
    catch (err) { if (err.code !== "EAGAIN") throw err; Bun.sleepSync(5); }
  }
};
const drain = () => {
  for (const [tag, name] of [["O", "out"], ["E", "err"]]) {
    if (!existsSync(join(runDir, name))) continue;
    const fd = openSync(join(runDir, name), "r");
    const buf = Buffer.allocUnsafe(64 * 1024);
    for (let n; (n = readSync(fd, buf, 0, buf.length, offsets[tag])) > 0; ) {
      offsets[tag] += n;
      emit(\`\${tag}:\${offsets[tag]}:\${buf.toString("base64", 0, n)}\`);
    }
    closeSync(fd);
  }
};
const finish = (code) => { drain(); emit(\`X:\${code}\`); process.exit(code); };
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (err) { return err.code === "EPERM"; } };

mkdirSync(join(ciRoot, "runs"), { recursive: true });
let mine = true;
try { mkdirSync(runDir); } catch (err) { if (err.code !== "EEXIST") throw err; mine = false; }
if (mine) {
  const config = JSON.stringify({ ciRoot, runDir, ciArgs: req.ciArgs });
  const child = Bun.spawn([process.execPath, "-e", runnerJs, config], { cwd: join(ciRoot, "work"), stdio: ["ignore", "ignore", "ignore"], detached: true });
  child.unref();
  writeFileSync(pidFile + ".tmp", String(child.pid));
  renameSync(pidFile + ".tmp", pidFile);
}

const startedAt = Date.now();
let beatAt = startedAt;
while (true) {
  drain();
  const pid = existsSync(pidFile) ? Number(readFileSync(pidFile, "utf8")) : 0;
  const dead = pid > 0 ? !alive(pid) : Date.now() - startedAt > 10000;
  if (existsSync(exitFile)) finish(Number(readFileSync(exitFile, "utf8")));
  if (dead) finish(${LOST_RUN_EXIT});
  if (Date.now() - beatAt >= 20000) { beatAt = Date.now(); emit(\`H:\${Math.round((beatAt - startedAt) / 1000)}\`); }
  await Bun.sleep(150);
}
`.trim();

// ── Job ─────────────────────────────────────────────────────────────────────

function buildJobManifest(o: { jobName: string; image: string; size: RunnerSize; checkout: string }): Record<string, unknown> {
  const { cpu, memory, ephemeral } = RUNNER_SIZES[o.size];
  // The runner-egress NetworkPolicy selects on `component: runner`.
  const labels = { "app.kubernetes.io/component": "runner", "app.kubernetes.io/managed-by": MANAGED_BY, [CHECKOUT_LABEL]: o.checkout };
  return {
    apiVersion: "batch/v1",
    kind: "Job",
    metadata: { name: o.jobName, labels },
    spec: {
      backoffLimit: 0,
      activeDeadlineSeconds: POD_DEADLINE_SECONDS,
      ttlSecondsAfterFinished: 60,
      template: {
        // Node scale-down would otherwise evict the pod mid-gate.
        metadata: { labels, annotations: { "cluster-autoscaler.kubernetes.io/safe-to-evict": "false" } },
        spec: {
          restartPolicy: "Never",
          serviceAccountName: `${o.size}-gha-rs-no-permission`,
          automountServiceAccountToken: false,
          nodeSelector: { "ci-runners/pool": "runners", "cloud.google.com/compute-class": "ci-runners" },
          tolerations: [
            { key: "ci-runners/runner", operator: "Equal", value: "true", effect: "NoSchedule" },
            { key: "cloud.google.com/compute-class", operator: "Equal", value: "ci-runners", effect: "NoSchedule" },
          ],
          volumes: [{ name: "ci-scratch", emptyDir: {} }],
          containers: [
            {
              name: "runner",
              image: o.image,
              imagePullPolicy: "Always",
              command: ["/usr/local/bin/bun", "-e", POD_WATCHDOG_JS],
              env: [
                { name: "CI_REMOTE_IDLE_SECONDS", value: "180" },
                { name: "TMPDIR", value: "/tmp/ci" },
              ],
              volumeMounts: [{ name: "ci-scratch", mountPath: "/tmp/ci" }],
              resources: { requests: { cpu, memory, "ephemeral-storage": ephemeral }, limits: { cpu, memory } },
            },
          ],
        },
      },
    },
  };
}

// ── kubectl ─────────────────────────────────────────────────────────────────

export interface KubeTarget {
  readonly context: string;
  readonly namespace: string;
}

const targetArgs = (target: KubeTarget): string[] => ["--context", target.context, "-n", target.namespace];
/** SPDY exec streams drop when quiet; WebSocket ones do not. */
const kubectlEnv = (): Env => ({ KUBECTL_REMOTE_COMMAND_WEBSOCKETS: "true", ...process.env });

function kubectl(args: readonly string[], input?: string): { ok: boolean; stdout: string; stderr: string } {
  const res = spawnSync("kubectl", args, { input, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, env: kubectlEnv(), timeout: 120_000 });
  return { ok: res.status === 0, stdout: res.stdout ?? "", stderr: (res.stderr || res.error?.message || "").trim() };
}

const deleteJob = (target: KubeTarget, jobName: string, wait: boolean) =>
  kubectl([...targetArgs(target), "delete", "job", jobName, "--ignore-not-found=true", `--wait=${wait}`]);

function jobIsLive(target: KubeTarget, jobName: string): boolean {
  const res = kubectl([...targetArgs(target), "get", "job", jobName, "--ignore-not-found=true", "-o", "json"]);
  // Unknown is not "gone": the caller deletes a job that is not live, and another run may be using it.
  if (!res.ok) throw new Error(`cannot read ${jobName}: ${res.stderr}`);
  if (!res.stdout.trim()) return false;
  const job = JSON.parse(res.stdout) as { metadata?: { deletionTimestamp?: string }; status?: { active?: number; succeeded?: number; failed?: number } };
  return !job.metadata?.deletionTimestamp && !job.status?.succeeded && !job.status?.failed;
}

async function waitForPod(target: KubeTarget, jobName: string, log: Writer): Promise<string> {
  const deadline = Date.now() + 300_000;
  await log(`[ci-remote] waiting for ${jobName}'s pod (a cold node takes a minute or two)\n`);
  while (Date.now() < deadline) {
    const res = kubectl([...targetArgs(target), "get", "pods", "-l", `job-name=${jobName}`, "-o", "json"]);
    if (res.ok) {
      const pods = JSON.parse(res.stdout) as { items: Array<{ metadata: { name: string; deletionTimestamp?: string }; status?: { phase?: string } }> };
      const pod = pods.items.find((p) => !p.metadata.deletionTimestamp);
      if (pod?.status?.phase === "Running") return pod.metadata.name;
      if (pod?.status?.phase === "Failed" || pod?.status?.phase === "Succeeded") throw new Error(`pod ${pod.metadata.name} ended early (${pod.status.phase})`);
    }
    await Bun.sleep(1500);
  }
  throw new Error(`timed out waiting for ${jobName}'s pod to run`);
}

/**
 * Whether kubectl reported that the command itself ended or the pod is gone. Any other failure is the
 * connection's, and both in-pod scripts are safe to call again.
 */
const commandEnded = (stderr: string): boolean => /^command terminated with exit code \d+|\(NotFound\)/m.test(stderr);
const RECONNECT_DELAYS_MS: readonly number[] = [1000, 3000, 10_000, 20_000];

const liveChildren = new Set<ReturnType<typeof spawn>>();

export function streamExec(
  target: KubeTarget,
  podName: string,
  command: readonly string[],
  io: { readonly stdin: string; readonly onStdout?: Writer; readonly onStderr?: Writer },
): Promise<number> {
  return new Promise((resolveExit, reject) => {
    const child = spawn("kubectl", [...targetArgs(target), "exec", "-i", podName, "--", ...command], { env: kubectlEnv(), stdio: "pipe" });
    liveChildren.add(child);
    // Writes are ordered; a dead sink (EPIPE once the parent is gone) ends the stream instead of wedging it.
    let pending = Promise.resolve();
    const sink = (write: Writer | undefined) => {
      const decoder = new StringDecoder("utf8");
      return (chunk: Buffer) => {
        const text = decoder.write(chunk);
        pending = pending.then(() => write?.(text)).catch(() => void child.kill("SIGTERM"));
      };
    };
    child.stdout.on("data", sink(io.onStdout));
    child.stderr.on("data", sink(io.onStderr));
    child.on("error", (err) => {
      liveChildren.delete(child);
      reject(err);
    });
    child.on("close", (code) => {
      liveChildren.delete(child);
      void pending.then(() => resolveExit(code ?? LOST_RUN_EXIT));
    });
    // kubectl may exit before reading stdin; `close` reports that, and an unhandled EPIPE would end this process.
    child.stdin.on("error", () => undefined);
    child.stdin.end(io.stdin);
  });
}

async function bootstrapPod(target: KubeTarget, podName: string, payload: BootstrapPayload, log: Writer): Promise<void> {
  for (let attempt = 0; ; attempt += 1) {
    let stderr = "";
    const exit = await streamExec(target, podName, ["/usr/local/bin/bun", "-e", POD_BOOTSTRAP_JS], {
      stdin: JSON.stringify(payload),
      onStderr: (chunk) => void (stderr += chunk),
    });
    if (exit === 0) return;
    const delay = RECONNECT_DELAYS_MS[attempt];
    if (delay === undefined || commandEnded(stderr)) throw new Error(`bootstrap failed on ${podName} (exit ${exit}): ${stderr.trim()}`);
    await log("[ci-remote] lost the connection; retrying the bootstrap\n");
    await Bun.sleep(delay);
  }
}

/**
 * Runs `scripts/ci.ts` detached in the pod and streams its output, reattaching at the last byte offsets when
 * kubectl loses the connection. Without an exit frame no gate result exists, whatever kubectl exited with.
 */
export async function runDetachedCi(
  target: KubeTarget,
  podName: string,
  o: { readonly runId: string; readonly ciArgs: readonly string[]; readonly onStdout: Writer; readonly onStderr: Writer; readonly delaysMs?: readonly number[] },
): Promise<number> {
  const delays = o.delaysMs ?? RECONNECT_DELAYS_MS;
  const streams = {
    O: { offset: 0, decoder: new StringDecoder("utf8"), write: o.onStdout },
    E: { offset: 0, decoder: new StringDecoder("utf8"), write: o.onStderr },
  };
  for (let attempt = 0; ; attempt += 1) {
    let partial = "";
    let kubectlErr = "";
    let exitFrame: number | undefined;
    const onFrame = async (line: string): Promise<void> => {
      const [tag, value = "", data = ""] = line.split(":");
      if (tag === "O" || tag === "E") {
        const stream = streams[tag];
        stream.offset = Number(value);
        await stream.write(stream.decoder.write(Buffer.from(data, "base64")));
      } else if (tag === "H") await o.onStderr(`[ci-remote] still running (${value}s)\n`);
      else if (tag === "X") exitFrame = Number(value);
    };
    const request = JSON.stringify({ runId: o.runId, ciArgs: o.ciArgs, outOffset: streams.O.offset, errOffset: streams.E.offset });
    await streamExec(target, podName, ["/usr/local/bin/bun", "-e", POD_EXEC_CI_JS, request], {
      stdin: POD_RUNNER_JS,
      onStdout: async (chunk) => {
        const lines = (partial + chunk).split("\n");
        partial = lines.pop() ?? "";
        for (const line of lines) await onFrame(line);
      },
      onStderr: async (chunk) => {
        kubectlErr += chunk;
        await o.onStderr(chunk);
      },
    });
    if (exitFrame !== undefined) return exitFrame;
    const delay = delays[attempt];
    if (delay === undefined || commandEnded(kubectlErr)) return LOST_RUN_EXIT;
    await o.onStderr(`[ci-remote] lost the connection; reattaching (${attempt + 1}/${delays.length})\n`);
    await Bun.sleep(delay);
  }
}

// ── CLI ─────────────────────────────────────────────────────────────────────

/** Trips once, when the deadline passes or the process that started this one is gone. */
export function startLifetimeGuard(o: {
  readonly deadlineMs: number;
  readonly onTrip: (reason: "deadline" | "orphaned") => void;
  readonly readPpid?: () => number;
  readonly now?: () => number;
  readonly pollMs?: number;
}): ReturnType<typeof setInterval> {
  const readPpid = o.readPpid ?? (() => process.ppid);
  const now = o.now ?? Date.now;
  const [parent, startedAt] = [readPpid(), now()];
  const timer = setInterval(() => {
    const reason = readPpid() !== parent ? "orphaned" : now() - startedAt >= o.deadlineMs ? "deadline" : undefined;
    if (!reason) return;
    clearInterval(timer);
    o.onTrip(reason);
  }, o.pollMs ?? 2000);
  return timer;
}

/** This machine's checkout. A hash, never the path: anyone who can list Jobs can read a label. */
export const checkoutHash = (root: string): string => createHash("sha256").update(`${hostname()}\0${root}`).digest("hex").slice(0, 16);

const writeTo =
  (fd: 1 | 2): Writer =>
  (text) => {
    const buf = Buffer.from(text);
    for (let off = 0; off < buf.length; ) off += writeSync(fd, buf, off);
  };

/** Deletes this checkout's Jobs, or every checkout's with `all`. */
async function cleanup(target: KubeTarget, checkout: string, all: boolean, log: Writer): Promise<number> {
  const managed = `app.kubernetes.io/managed-by=${MANAGED_BY}`;
  const deleted = kubectl([...targetArgs(target), "delete", "jobs", "-l", all ? managed : `${managed},${CHECKOUT_LABEL}=${checkout}`, "--wait=false"]);
  const left = kubectl([...targetArgs(target), "get", "jobs", "-l", `${managed},${CHECKOUT_LABEL}!=${checkout}`, "-o", "name"]);
  if (!deleted.ok || !left.ok) {
    await log(`ci-remote: cleanup failed: ${deleted.stderr || left.stderr}\n`);
    return 1;
  }
  await log(`ci-remote: ${deleted.stdout.trim() || "no jobs to delete"}\n`);
  const others = left.stdout.split("\n").filter(Boolean).length;
  if (!all && others > 0) await log(`ci-remote: left ${others} job(s) of other checkouts (--cleanup --all deletes them too)\n`);
  return 0;
}

export async function runCiRemoteCli(
  argv: readonly string[],
  io: { readonly root?: string; readonly env?: Env; readonly stdout?: Writer; readonly stderr?: Writer } = {},
): Promise<number> {
  const env = io.env ?? process.env;
  const root = resolve(io.root ?? join(import.meta.dir, ".."));
  const out = io.stdout ?? writeTo(1);
  const log = io.stderr ?? writeTo(2);

  const parsed = parseCiRemoteArgs(argv, env);
  if (!parsed.ok) {
    await log(`ci-remote: ${parsed.error}\n`);
    return 2;
  }
  if (parsed.action === "help") {
    await out(`${USAGE}\n`);
    return 0;
  }
  const contexts = parsed.context ? [] : kubectl(["config", "get-contexts", "-o", "name"]).stdout.split("\n");
  const cluster = resolveCluster(contexts, parsed.context, env.MANDATE_CI_RUNNER_IMAGE?.trim());
  if (!cluster.ok) {
    await log(`ci-remote: ${cluster.error}\n`);
    return 2;
  }
  const target: KubeTarget = { context: cluster.context, namespace: parsed.namespace };
  const checkout = checkoutHash(root);
  if (parsed.action === "cleanup") return cleanup(target, checkout, parsed.all, log);

  const reuse = parsed.lifecycle === "reuse";
  const runId = randomBytes(8).toString("hex");
  let snapshot: ReturnType<typeof resolveSnapshot>;
  try {
    snapshot = resolveSnapshot(root);
  } catch (err) {
    await log(`ci-remote: cannot snapshot the working tree: ${err instanceof Error ? err.message : String(err)}\n`);
    return CI_INFRA_EXIT;
  }
  // The checkout and size are in a shared pod's name, so --cleanup and --size mean what they say.
  const suffix = reuse ? `${checkout.slice(0, 6)}-${parsed.size.slice("sib-".length)}` : runId.slice(0, 6);
  const jobName = `mandate-ci-${snapshot.hash.slice(0, 16)}-${suffix}`;
  let podName: string | undefined;

  const abandon = (): void => {
    for (const child of liveChildren) child.kill("SIGTERM");
    if (!reuse) deleteJob(target, jobName, false);
    else if (podName) {
      const script = `p=$(cat /tmp/ci/runs/${runId}/pid 2>/dev/null) && kill -TERM "-$p"`;
      kubectl([...targetArgs(target), "exec", podName, "--", "/bin/sh", "-c", script]);
    }
  };
  const onSignal = (): void => {
    abandon();
    process.exit(130);
  };
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);
  const guard = startLifetimeGuard({
    deadlineMs: Number(env.MANDATE_CI_REMOTE_DEADLINE_MS) || DEFAULT_DEADLINE_MS,
    onTrip: () => {
      abandon();
      process.exit(CI_INFRA_EXIT);
    },
  });

  try {
    if (!(reuse && jobIsLive(target, jobName))) {
      if (reuse) deleteJob(target, jobName, true);
      const manifest = buildJobManifest({ jobName, image: cluster.image, size: parsed.size, checkout });
      const created = kubectl([...targetArgs(target), "create", "-f", "-"], JSON.stringify(manifest));
      if (!created.ok && !(reuse && created.stderr.includes("AlreadyExists"))) throw new Error(`cannot create ${jobName}: ${created.stderr}`);
    }
    podName = await waitForPod(target, jobName, log);
    const started = performance.now();
    await bootstrapPod(target, podName, snapshot.payload, log);
    const seconds = ((performance.now() - started) / 1000).toFixed(1);
    await log(`[ci-remote] ${podName} (${parsed.size}) ready in ${seconds}s; running scripts/ci.ts ${parsed.ciArgs.join(" ")}\n`);
    const exit = await runDetachedCi(target, podName, { runId, ciArgs: parsed.ciArgs, onStdout: out, onStderr: log });
    if (exit >= 128) await log(`ci-remote: the run was lost on ${podName} (exit ${exit}); no gate result\n`);
    return ciRemoteExitFor(exit);
  } catch (err) {
    try {
      await log(`ci-remote: ${err instanceof Error ? err.message : String(err)}\n`);
    } catch {
      // stderr is gone; the exit code still has to say that there is no gate result.
    }
    return CI_INFRA_EXIT;
  } finally {
    clearInterval(guard);
    if (!reuse) deleteJob(target, jobName, false);
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);
  }
}

if (import.meta.main) process.exit(await runCiRemoteCli(process.argv.slice(2)));
