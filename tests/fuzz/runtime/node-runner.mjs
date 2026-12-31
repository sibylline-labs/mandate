/** `node node-runner.mjs < cases.json`: print the verdict of each case as a JSON array. */

import { readFileSync } from "node:fs";
import * as mandate from "../../../packages/core/dist/index.js";
import * as payments from "../../../packages/payments/dist/index.js";
import { evaluateAll } from "./verdicts.mjs";

const cases = JSON.parse(readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify(await evaluateAll(mandate, payments, cases)));
