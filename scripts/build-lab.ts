/**
 * Bundles packages/lab into self-contained ESM: `dist/index.js` for browsers and
 * servers, `dist/cli/bin.js` for Node and Bun. The Mandate packages are inlined so
 * `bunx @sibylline-labs/mandate-lab` installs one package and always runs the
 * Mandate code it was tested with.
 */

const SRC = "packages/lab/src";
const builds = [
  { entry: `${SRC}/index.ts`, target: "browser" },
  { entry: `${SRC}/cli/bin.ts`, target: "node" },
] as const;

for (const { entry, target } of builds) {
  const result = await Bun.build({ entrypoints: [entry], root: SRC, outdir: "packages/lab/dist", target, format: "esm" });
  if (!result.success) {
    for (const log of result.logs) console.error(log);
    process.exit(1);
  }
  console.log(`lab: built ${entry.replace("/src/", "/dist/").replace(".ts", ".js")} (${result.outputs[0]?.size ?? 0} bytes)`);
}
