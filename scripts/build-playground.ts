/**
 * Bundle `playground/src/main.ts` into a pure browser ESM artifact (`playground/dist/playground.js`)
 * with zero Node built-ins or external CDN dependencies.
 */

const result = await Bun.build({
  entrypoints: ["playground/src/main.ts"],
  outdir: "playground/dist",
  naming: "playground.js",
  target: "browser",
  format: "esm",
  minify: false,
});

if (!result.success) {
  for (const log of result.logs) console.error(log);
  process.exit(1);
}

const size = result.outputs[0]?.size ?? 0;
console.log(`playground: built playground/dist/playground.js (${size} bytes)`);
