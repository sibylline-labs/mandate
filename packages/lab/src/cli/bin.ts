#!/usr/bin/env node
import { runLabCli } from "./main.js";

process.exitCode = await runLabCli(process.argv.slice(2), {
  stdout: (line) => process.stdout.write(`${line}\n`),
  stderr: (line) => process.stderr.write(`${line}\n`),
});
