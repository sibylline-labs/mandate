/** `fuzz:crypto`: signature, key, and WebAuthn input must get the same verdict in Bun, Node, and workerd. */

import { clientDataCases, deepRootCases, flagCases, jwkCases, randomCase, scalarCases, type SeededCase } from "../lib/crypto-corpus.js";
import { forgeJws, newKeys } from "../lib/forge.js";
import type { CampaignOptions } from "../lib/options.js";
import { Recorder, type CampaignResult } from "../lib/report.js";
import { compareRuntimes } from "../lib/runtimes.js";
import { wycheproofCases } from "../lib/wycheproof.js";
import { startWorkerd } from "../lib/workerd.js";

const CHUNK = 20_000;

export async function runCrypto({ range, shard }: CampaignOptions): Promise<CampaignResult> {
  const rec = new Recorder("fuzz:crypto");
  const workerd = await startWorkerd("crypto");
  try {
    const keys = await newKeys(8);
    const key = keys[0]!;
    // The fixed cases do not depend on the seed, so one shard runs them.
    if (shard === 0) {
      // The valid ES256 vectors carry payloads that are not JSON objects, so the accepting case is our own.
      const control: SeededCase = { id: "jws/valid", kind: "jws", input: { jws: await forgeJws(key, { alg: "ES256" }, { a: 1 }), jwk: key.jwk }, want: "ok" };
      const fixed = [control, ...wycheproofCases(), ...(await scalarCases(key)), ...jwkCases(key), ...(await flagCases(key)), ...(await clientDataCases(key)), ...(await deepRootCases(key))];
      rec.note(`${fixed.length} fixed cases, ${fixed.filter((c) => c.id.startsWith("wycheproof/")).length} from Wycheproof`);
      await compareRuntimes(rec, workerd, fixed);
    }
    for (let done = 0; done < range.count; done += CHUNK) {
      const cases: Array<SeededCase> = [];
      for (let i = done; i < Math.min(done + CHUNK, range.count); i += 1) cases.push(await randomCase(range.start + i, keys));
      await compareRuntimes(rec, workerd, cases);
    }
    return rec.result();
  } finally {
    await workerd.stop();
  }
}
