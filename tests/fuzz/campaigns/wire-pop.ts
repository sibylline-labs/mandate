/** `fuzz:wire-pop`: signed tokens, delegation chains, and HTTP requests changed on the way to the verifier. */

import { createMemoryReplayStore } from "../../../packages/core/dist/index.js";
import { chainCase, confusionCases, rootCases } from "../lib/chain-corpus.js";
import type { SeededCase } from "../lib/crypto-corpus.js";
import { newKeys, NOW } from "../lib/forge.js";
import { httpCases, urlCases } from "../lib/http-corpus.js";
import type { CampaignOptions } from "../lib/options.js";
import { createRng } from "../lib/prng.js";
import { Recorder, type CampaignResult } from "../lib/report.js";
import { compareRuntimes } from "../lib/runtimes.js";
import { startWorkerd } from "../lib/workerd.js";

const CHUNK = 2_000;

/** Below capacity, a nonce is accepted once in its lifetime, whatever order the clock and the retries arrive in. */
export function replayStore(rec: Recorder, seed: number): void {
  const rng = createRng(seed);
  const store = createMemoryReplayStore({ maxEntries: 1_000 });
  const seen = new Map<string, number>();
  let now = NOW;
  for (let i = 0; i < 40; i += 1) {
    now += rng.int(0, 20);
    const jti = `j${rng.int(0, 12)}`;
    const until = now + rng.int(1, 90);
    const live = (seen.get(jti) ?? 0) > now;
    const accepted = store.consume(jti, until, now);
    if (!rec.check(accepted === !live, "nonce-once", seed, () => `${jti} at ${now}: accepted=${accepted}, live until ${seen.get(jti)}`)) return;
    if (accepted) seen.set(jti, until);
    rec.hit(accepted ? "nonce-accepted" : "nonce-replayed");
  }
}

export async function runWirePop({ range, shard }: CampaignOptions): Promise<CampaignResult> {
  const rec = new Recorder("fuzz:wire-pop");
  const workerd = await startWorkerd("wire-pop");
  try {
    const keys = await newKeys(12);
    if (shard === 0) await compareRuntimes(rec, workerd, [...(await rootCases(keys)), ...(await confusionCases(keys[0]!)), ...(await httpCases(keys))]);
    for (let done = 0; done < range.count; done += CHUNK) {
      const part = { start: range.start + done, count: Math.min(CHUNK, range.count - done) };
      const cases: Array<SeededCase> = await urlCases(part, keys);
      for (let i = 0; i < part.count; i += 1) {
        cases.push(...(await chainCase(part.start + i, keys)));
        replayStore(rec, part.start + i);
      }
      await compareRuntimes(rec, workerd, cases);
    }
    return rec.result();
  } finally {
    await workerd.stop();
  }
}
