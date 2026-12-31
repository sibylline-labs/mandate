/**
 * Two stateless edge Workers sell on one card whose holds live in a third Worker's Durable Object.
 * Processes are killed while purchases are in flight. An approval the buyer saw must survive, and the cap must hold.
 */

import { rootRequestDigest } from "../../../packages/core/dist/index.js";
import { buildPaymentScope } from "../../../packages/payments/dist/index.js";
import { forgeRoot, newKeys, NOW, ORIGIN, rootRequest, RP_ID, type Key } from "./forge.js";
import { createRng } from "./prng.js";
import type { Recorder } from "./report.js";
import { startWorkerd, type WorkerdServer } from "./workerd.js";

interface Decision {
  readonly code: string;
  readonly hold: { readonly replayed: boolean } | null;
}
interface Bucket {
  readonly scope: string;
  readonly max: number;
  readonly settled: number;
  readonly held: number;
}

export async function chaos(rec: Recorder, seed: number, rounds: number): Promise<void> {
  const rng = createRng(seed);
  const workers: Array<WorkerdServer> = [];
  try {
    for (const name of ["chaos-holds", "chaos-edge-a", "chaos-edge-b"]) workers.push(await startWorkerd(name));
    const [origin, ...edges] = workers as [WorkerdServer, WorkerdServer, WorkerdServer];
    const [holder] = (await newKeys(1)) as [Key];
    const cap = 5_000;
    const request = rootRequest({ scopes: [buildPaymentScope({ maxCents: cap, currency: "USD" })], max_uses: 10_000 });
    const proof = await forgeRoot(holder, request);
    const rootId = await rootRequestDigest(request);
    const options = { expectedRpId: RP_ID, expectedOrigin: ORIGIN, now: NOW, holdTimeoutMs: 2_000 };
    const seen = new Map<string, number>();
    const buy = async (edge: WorkerdServer, authorizationId: string, amountCents: number): Promise<Decision | null> => {
      try {
        return await edge.post<Decision>("/authorize", { input: { request: { authorizationId, amountCents, currency: "USD", mcc: "5411" }, proof, enrolledPasskeys: [holder.jwk] }, options, holdsUrl: origin.url });
      } catch {
        return null; // The edge died before it answered.
      }
    };
    const amounts = new Map<string, number>();
    for (let round = 0; round < rounds; round += 1) {
      const victim = workers[round % workers.length]!;
      const purchases = Array.from({ length: 24 }, (_, i) => {
        const id = `c${round}-${rng.int(0, 15)}`;
        if (!amounts.has(id)) amounts.set(id, rng.int(1, 250));
        return { id, edge: edges[i % 2]!, wait: rng.int(0, 12) };
      });
      const killed = Bun.sleep(rng.int(1, 10)).then(() => victim.crash());
      const answers = await Promise.all(purchases.map(async ({ id, edge, wait }) => { await Bun.sleep(wait); return [id, await buy(edge, id, amounts.get(id)!)] as const; }));
      await killed;
      for (const [id, decision] of answers) {
        rec.hit(`chaos ${decision?.code ?? "no answer"}`);
        if (decision?.code === "approved") seen.set(id, amounts.get(id)!);
      }
      // Every approval a buyer saw is still there, under the same ID, and costs nothing to ask about again.
      for (const [id, amount] of seen) {
        const again = await buy(edges[0], id, amount);
        rec.check(again?.code === "approved" && again.hold?.replayed === true, "approval-survives-crash", seed, () => `${id} after killing worker ${round % workers.length}: ${JSON.stringify(again)}`);
      }
      const buckets = await origin.post<Array<Bucket>>("/buckets", { rootId });
      const money = buckets.find((b) => b.scope !== "max_uses");
      const owed = [...seen.values()].reduce((a, b) => a + b, 0);
      const known = [...amounts].filter(([id]) => id.startsWith("c")).reduce((n, [, a]) => n + a, 0);
      const held = money === undefined ? 0 : money.held + money.settled;
      rec.check(held <= cap && held >= owed && held <= known, "money-adds-up", seed, () => `held ${held}, promised ${owed}, asked ${known}, cap ${cap}`);
      const uses = buckets.find((b) => b.scope === "max_uses");
      rec.check((uses?.settled ?? 0) >= seen.size && (uses?.settled ?? 0) <= amounts.size, "uses-add-up", seed, () => `${uses?.settled} uses for ${seen.size} approvals`);
    }
    rec.check(seen.size > 0, "chaos-made-progress", seed, () => "no purchase was ever approved");
  } finally {
    for (const w of workers) await w.stop();
  }
}
