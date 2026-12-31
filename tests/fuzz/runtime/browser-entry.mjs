/** Bundled into the page under test, so Chromium's own WebCrypto and parsers judge the shared cases. */

import * as mandate from "../../../packages/core/dist/index.js";
import * as payments from "../../../packages/payments/dist/index.js";
import { evaluateAll } from "./verdicts.mjs";

globalThis.__verdicts = (cases) => evaluateAll(mandate, payments, cases);
