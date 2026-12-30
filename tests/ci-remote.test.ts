import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  CI_INFRA_EXIT,
  POD_BOOTSTRAP_JS,
  POD_EXEC_CI_JS,
  checkoutHash,
  ciRemoteExitFor,
  parseCiRemoteArgs,
  resolveCluster,
  resolveSnapshot,
  runCiRemoteCli,
  runDetachedCi,
  shouldOffloadToRemoteCi,
  startLifetimeGuard,
  streamExec,
} from "../scripts/ci-remote.js";

const TARGET = { context: "ctx", namespace: "ns" };
const DROP = `E1230 23:35:35.187101   76233 v2.go:150] "Unhandled Error" err="next reader: read tcp: i/o timeout"`;
const realPath = process.env.PATH;
const dirs: string[] = [];

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "ci-remote-"));
  dirs.push(dir);
  return dir;
}

/** Puts an executable `kubectl` first on PATH until the test ends. */
function fakeKubectl(source: string): string {
  const dir = scratch();
  writeFileSync(join(dir, "kubectl"), source);
  chmodSync(join(dir, "kubectl"), 0o755);
  process.env.PATH = `${dir}:${realPath}`;
  return dir;
}

afterEach(() => {
  process.env.PATH = realPath;
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function git(cwd: string, ...args: string[]): string {
  const res = spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { cwd, encoding: "utf8" });
  if (res.status !== 0) throw new Error(`git ${args.join(" ")}: ${res.stderr}`);
  return res.stdout.trim();
}

describe("ci-remote decisions", () => {
  // admits: algorithmic: `--only` runs share a warm pod while a full run must not, and conflicting or valueless flags must refuse
  test("lifecycle and flag conflicts", () => {
    expect(parseCiRemoteArgs(["--only", "scrub"], {})).toMatchObject({ action: "run", lifecycle: "reuse", ciArgs: ["--only", "scrub"] });
    expect(parseCiRemoteArgs(["--oneshot", "--only=scrub"], {})).toMatchObject({ action: "run", lifecycle: "oneshot" });
    expect(parseCiRemoteArgs(["--size=sib-4vcpu", "--context", "c"], {})).toMatchObject({ lifecycle: "oneshot", size: "sib-4vcpu", context: "c", ciArgs: [] });
    expect(parseCiRemoteArgs(["--cleanup", "--all"], {})).toMatchObject({ action: "cleanup", all: true });
    for (const argv of [["--oneshot", "--reuse"], ["--cleanup", "--only", "scrub"], ["--size", "huge"], ["--size"], ["--context", "--reuse"], ["--only", "nope"]]) {
      expect(parseCiRemoteArgs(argv, {}).ok).toBe(false);
    }
    expect(parseCiRemoteArgs([], { MANDATE_CI_REMOTE_SIZE: "huge" }).ok).toBe(false);
  });

  // admits: algorithmic: a flag inherited inside the pod or a GitHub job would start pods forever
  test("offloads for either flag, never inside a pod or GitHub Actions", () => {
    expect([{}, { MANDATE_CI_REMOTE: "0" }, { MANDATE_CI_REMOTE: "1" }, { ERIS_CI_REMOTE: "true" }].map(shouldOffloadToRemoteCi)).toEqual([false, false, true, true]);
    expect(shouldOffloadToRemoteCi({ ERIS_CI_REMOTE: "1", MANDATE_IN_REMOTE_POD: "1" })).toBe(false);
    expect(shouldOffloadToRemoteCi({ MANDATE_CI_REMOTE: "1", GITHUB_ACTIONS: "true" })).toBe(false);
  });

  // admits: algorithmic: an absent or ambiguous cluster must refuse, never guess one or run somewhere else
  test("resolves exactly one runner cluster and derives its image", () => {
    const runners = "gke_acme-ci_europe-west1-b_ci-runners";
    expect(resolveCluster(["minikube", "gke_acme_us-east1_prod", runners], undefined, undefined)).toEqual({
      ok: true,
      context: runners,
      image: "europe-west1-docker.pkg.dev/acme-ci/ci-runners/runner:current",
    });
    expect(resolveCluster([], undefined, "img").ok).toBe(false);
    expect(resolveCluster([runners, "gke_other_us-east1_ci-runners"], undefined, undefined).ok).toBe(false);
    expect(resolveCluster([], "minikube", undefined).ok).toBe(false);
    expect(resolveCluster([], "minikube", "img")).toEqual({ ok: true, context: "minikube", image: "img" });
  });

  // admits: algorithmic: a killed pod read as a gate failure would blame the change for lost infrastructure
  test("maps signal exits to infra and passes gate exits through", () => {
    expect([0, 1, 2, 3, 127, 128, 137, 143].map(ciRemoteExitFor)).toEqual([0, 1, 2, 1, 1, CI_INFRA_EXIT, CI_INFRA_EXIT, CI_INFRA_EXIT]);
  });
});

// admits: boundary-io: real git bundle and apply through the real in-pod bootstrap; the scrub gate needs the true commits, not a squashed copy
test("the bootstrap rebuilds history, uncommitted edits and untracked files", () => {
  const src = scratch();
  const pod = scratch();
  git(src, "init", "-q");
  writeFileSync(join(src, ".gitignore"), "ignored\n");
  writeFileSync(join(src, "keep.ts"), "1\n");
  writeFileSync(join(src, "gone.ts"), "1\n");
  git(src, "add", "-A");
  git(src, "commit", "-qm", "first");
  git(src, "commit", "-qm", "second", "--allow-empty");
  // User settings that would otherwise change the patch the pod applies.
  for (const [key, value] of [["diff.noprefix", "true"], ["diff.context", "0"], ["core.autocrlf", "input"]] as const) git(src, "config", key, value);
  writeFileSync(join(src, "keep.ts"), "2\r\n");
  rmSync(join(src, "gone.ts"));
  writeFileSync(join(src, "ignored"), "x");
  writeFileSync(join(src, "staged.bin"), Buffer.from([0, 255, 1]));
  git(src, "add", "staged.bin");
  symlinkSync("keep.ts", join(src, "link"));
  mkdirSync(join(src, "new dir"));
  writeFileSync(join(src, "new dir", "tool.sh"), "#!/bin/sh\n");
  chmodSync(join(src, "new dir", "tool.sh"), 0o755);

  const { hash, payload } = resolveSnapshot(src);
  const boot = () =>
    spawnSync(process.execPath, ["-e", POD_BOOTSTRAP_JS], {
      env: { ...process.env, CI_REMOTE_ROOT: pod },
      input: JSON.stringify({ ...payload, skipInstall: true }),
      encoding: "utf8",
    });
  expect(boot()).toMatchObject({ status: 0, stderr: "" });
  const work = join(pod, "work");
  expect(git(work, "log", "--format=%H %s")).toBe(git(src, "log", "--format=%H %s"));
  expect(git(work, "rev-parse", "--is-shallow-repository")).toBe("false");
  expect(readFileSync(join(work, "keep.ts"), "utf8")).toBe("2\r\n");
  expect(readlinkSync(join(work, "link"))).toBe("keep.ts");
  expect([...readFileSync(join(work, "staged.bin"))]).toEqual([0, 255, 1]);
  expect(statSync(join(work, "new dir", "tool.sh")).mode & 0o111).not.toBe(0);
  expect([existsSync(join(work, "gone.ts")), existsSync(join(work, "ignored"))]).toEqual([false, false]);

  // A second bootstrap of a warm pod leaves the workspace alone.
  writeFileSync(join(work, "keep.ts"), "touched\n");
  expect(boot().status).toBe(0);
  expect(readFileSync(join(work, "keep.ts"), "utf8")).toBe("touched\n");

  writeFileSync(join(src, "new dir", "tool.sh"), "#!/bin/bash\n");
  expect(resolveSnapshot(src).hash).not.toBe(hash);
});

describe("ci-remote detached run", () => {
  /** A pod whose ci.ts counts its starts, behind a kubectl that drops the first `drops` streams after one frame. */
  function pod(drops: number): { starts: () => number } {
    const root = scratch();
    mkdirSync(join(root, "work", "scripts"), { recursive: true });
    writeFileSync(
      join(root, "work", "scripts", "ci.ts"),
      `import { appendFileSync } from "node:fs";
appendFileSync(${JSON.stringify(join(root, "starts"))}, "1");
process.stdout.write("part-1 ✓\\n");
process.stderr.write("err-1\\n");
await Bun.sleep(400);
process.stdout.write(\`part-2 \${process.env.MANDATE_IN_REMOTE_POD}\\n\`);
process.exit(process.argv.includes("--fail") ? 1 : 0);
`,
    );
    fakeKubectl(`#!${process.execPath}
import { appendFileSync, readFileSync } from "node:fs";
const attempts = ${JSON.stringify(join(root, "attempts"))};
appendFileSync(attempts, "1");
const cmd = process.argv.slice(process.argv.indexOf("--") + 1);
const child = Bun.spawn([process.execPath, ...cmd.slice(1)], {
  env: { ...process.env, CI_REMOTE_ROOT: ${JSON.stringify(root)} },
  stdin: "inherit",
  stdout: "pipe",
  stderr: "inherit",
});
const dropping = readFileSync(attempts, "utf8").length <= ${drops};
let text = "";
for await (const chunk of child.stdout) {
  text += Buffer.from(chunk).toString();
  if (dropping && text.includes("\\n")) break;
}
if (dropping) {
  child.kill("SIGKILL");
  process.stdout.write(text.slice(0, text.indexOf("\\n") + 1));
  process.stderr.write(${JSON.stringify(`${DROP}\n`)});
  process.exit(1);
}
process.stdout.write(text);
process.exit(await child.exited);
`);
    return { starts: () => readFileSync(join(root, "starts"), "utf8").length };
  }

  async function run(ciArgs: string[]): Promise<{ code: number; out: string; err: string }> {
    let out = "";
    let err = "";
    const code = await runDetachedCi(TARGET, "pod", { runId: "r1", ciArgs, onStdout: (c) => void (out += c), onStderr: (c) => void (err += c), delaysMs: [1, 1, 1] });
    return { code, out, err };
  }

  // admits: boundary-io: a dropped kubectl stream must resume the same run at the same byte, not start ci.ts again or repeat output
  test("reattaches to the same run after a dropped stream", async () => {
    const { starts } = pod(2);
    const res = await run([]);
    expect(res).toMatchObject({ code: 0, out: "part-1 ✓\npart-2 1\n" });
    expect(res.err).toContain("err-1\n");
    expect(res.err).toContain("reattaching (2/3)");
    expect(starts()).toBe(1);
  });

  // admits: boundary-io: a snapshot that cannot be taken is not a gate result, so an uncaught throw (exit 1) would blame the change
  test("a tree that cannot be snapshotted is infra, not a failed gate", async () => {
    let err = "";
    const code = await runCiRemoteCli(["--context", "ctx"], { root: scratch(), env: { MANDATE_CI_RUNNER_IMAGE: "img" }, stderr: (c) => void (err += c) });
    expect(code).toBe(CI_INFRA_EXIT);
    expect(err).toContain("cannot snapshot the working tree");
  });

  // admits: boundary-io: a failed gate is a result, so it returns 1 and is not retried
  test("returns a failed gate's exit without retrying", async () => {
    const { starts } = pod(0);
    expect(await run(["--fail"])).toMatchObject({ code: 1, out: "part-1 ✓\npart-2 1\n" });
    expect(starts()).toBe(1);
  });

  // admits: boundary-io: kubectl exits 1 for a deleted pod too; without an exit frame that must read as infra, not a failed gate
  test.each([
    ["repeated drops", DROP],
    ["a deleted pod", "Error from server (NotFound): pods not found"],
  ])("%s without an exit frame is infra", async (_name, stderr) => {
    fakeKubectl(`#!/bin/sh\necho '${stderr}' >&2\nexit 1\n`);
    expect(ciRemoteExitFor((await run([])).code)).toBe(CI_INFRA_EXIT);
  });

  // admits: boundary-io: a runner killed before writing its exit file (OOM) must drain its log and end, not hang
  test("drains the log and ends when the runner is dead", () => {
    const root = scratch();
    const runDir = join(root, "runs", "dead");
    mkdirSync(runDir, { recursive: true });
    writeFileSync(join(runDir, "out"), "last\n");
    writeFileSync(join(runDir, "pid"), String(spawnSync("true").pid));
    const req = JSON.stringify({ runId: "dead", ciArgs: [], outOffset: 0, errOffset: 0 });
    const res = spawnSync(process.execPath, ["-e", POD_EXEC_CI_JS, req], { env: { ...process.env, CI_REMOTE_ROOT: root }, input: "", encoding: "utf8" });
    expect(res.stdout).toBe(`O:5:${Buffer.from("last\n").toString("base64")}\nX:137\n`);
  });

  // admits: boundary-io: output that can no longer be written (EPIPE after the parent dies) must end the exec, not leave it pending forever
  test("ends the stream when the output sink throws", async () => {
    fakeKubectl("#!/bin/sh\necho line\nexec sleep 60\n");
    const onStdout = () => Promise.reject(new Error("EPIPE"));
    const outcome = await Promise.race([streamExec(TARGET, "pod", ["true"], { stdin: "", onStdout }), Bun.sleep(4000).then(() => "wedged")]);
    expect(outcome).not.toBe("wedged");
  });
});

// admits: algorithmic: the two trip conditions and their once-only firing are branches over an injected clock and parent pid
test("the lifetime guard trips once, on the deadline or a lost parent", async () => {
  for (const reason of ["deadline", "orphaned"] as const) {
    let clock = 0;
    let ppid = 100;
    const trips: string[] = [];
    const timer = startLifetimeGuard({ deadlineMs: 1000, pollMs: 2, now: () => clock, readPpid: () => ppid, onTrip: (r) => trips.push(r) });
    await Bun.sleep(20);
    expect(trips).toEqual([]);
    if (reason === "deadline") clock = 1000;
    else ppid = 1;
    await Bun.sleep(20);
    clearInterval(timer);
    expect(trips).toEqual([reason]);
  }
});

describe("ci-remote --cleanup", () => {
  /** Runs the real CLI against a kubectl holding one `<job> <checkout>` per line. */
  async function cleanup(argv: string[], jobs: string[]): Promise<{ code: number; err: string; left: string[] }> {
    const store = join(scratch(), "jobs");
    writeFileSync(store, jobs.join("\n"));
    fakeKubectl(`#!${process.execPath}
import { readFileSync, writeFileSync } from "node:fs";
const args = process.argv.slice(2);
const store = ${JSON.stringify(store)};
const jobs = readFileSync(store, "utf8").split("\\n").filter(Boolean);
const matches = (job) => args[args.indexOf("-l") + 1].split(",").every((term) => {
  const [, key, not, value] = /^([^!=]+)(!?)=(.*)$/.exec(term);
  const actual = key === "ci-remote/checkout" ? job.split(" ")[1] : "mandate-ci-remote";
  return (actual === value) !== (not === "!");
});
const hit = jobs.filter(matches);
if (args.includes("delete")) writeFileSync(store, jobs.filter((j) => !hit.includes(j)).join("\\n"));
console.log(hit.map((j) => j.split(" ")[0]).join("\\n"));
`);
    let err = "";
    const code = await runCiRemoteCli([...argv, "--context", "ctx"], { root: "/work/mine", env: { MANDATE_CI_RUNNER_IMAGE: "img" }, stderr: (c) => void (err += c) });
    return { code, err, left: readFileSync(store, "utf8").split("\n").filter(Boolean) };
  }
  const mine = `job-a ${checkoutHash("/work/mine")}`;
  const theirs = `job-b ${checkoutHash("/work/theirs")}`;

  // admits: boundary-io: cleaning up must not kill another checkout's run unless `--all` asks for it
  test("deletes this checkout's jobs, and everyone's only with --all", async () => {
    const own = await cleanup(["--cleanup"], [mine, theirs]);
    expect(own).toMatchObject({ code: 0, left: [theirs] });
    expect(own.err).toContain("left 1 job(s) of other checkouts");
    expect(await cleanup(["--cleanup", "--all"], [mine, theirs])).toMatchObject({ code: 0, left: [] });
  });
});
