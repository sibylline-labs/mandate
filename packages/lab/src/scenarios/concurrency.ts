/** Concurrent double spend: one live race, then a seeded search for the interleaving. */

import { createPaymentMandateGate } from "@sibylline-labs/mandate-payments";
import { CITATIONS } from "../citations.js";
import { collectConcurrencyEvidence, type MandateConcurrencyDst } from "../concurrency/contract.js";
import { DEFAULT_CAP_MINOR as CAP, DEFAULT_RACERS as RACERS } from "../concurrency/runner.js";
import { ap2CheckBudget } from "../models/upstream.js";
import type { ScenarioResult } from "../types.js";
import { NOW, offlineOptions, pounds, rootRequest, spend, step, type World } from "../world.js";

const DRAW = 30_000;

export async function concurrentDoubleSpend(
  { passkey, agent }: World,
  runner: MandateConcurrencyDst,
  range: { readonly seed: number; readonly count: number },
): Promise<ScenarioResult> {
  const evidence = await collectConcurrencyEvidence(runner, { ...range, capMinor: CAP, racers: RACERS });
  const racers = Array.from({ length: RACERS }, (_, i) => i);

  let recorded = 0;
  const pastSpend = racers.map(() => recorded);
  const approved = pastSpend.filter((past) => ap2CheckBudget(CAP, DRAW, past).length === 0).length;
  for (let i = 0; i < approved; i++) recorded += DRAW;
  const overspend = Math.max(0, recorded - CAP);

  const proof = await passkey.signRootProof(rootRequest([spend(CAP)], agent));
  const gate = createPaymentMandateGate({ offline: offlineOptions({ passkey }), now: () => NOW });
  const draws = await Promise.all(
    racers.map(() =>
      gate.authorize({
        rail: "crossmint",
        operation: "lab_draw",
        amountCents: DRAW,
        currency: "GBP",
        reserveSpend: true,
        credential: { kind: "offline", proof },
      }),
    ),
  );
  const codes = draws.flatMap((d) => (d.ok ? [] : [d.code]));
  const settled = (draws.length - codes.length) * DRAW;

  return {
    id: "concurrent-double-spend",
    title: "Racing agents each pass the same budget check",
    target: "AP2 v0.2 and Verifiable Intent v0.1 budget evaluation",
    finding:
      "Both specs describe reading past spend, checking, then recording. Neither says those steps must be atomic, so an implementation that follows them literally can approve concurrent draws against the same stale total.",
    citations: [CITATIONS.ap2BudgetEvaluation, CITATIONS.viBudgetCheck],
    concessions: [
      "Both specs require cumulative spend to be tracked, and AP2 tells agents not to present overlapping mandates. A network that runs the check and the record in one serialisable transaction is not vulnerable.",
      "This models the written steps. It is not a test of any live payment network.",
      "Mandate's hold is atomic only within the store that owns it. The in-memory store here covers one process; several verifiers need one shared store, such as a Durable Object. Offline proofs alone cannot enforce a cumulative cap.",
    ],
    upstream: {
      exploited: overspend > 0,
      exposedMinor: overspend,
      reach: "settled over the cap",
      steps: [
        step(`${RACERS} agents`, "read past spend at the same moment", "ok", `each sees ${pounds(0)} of ${pounds(CAP)}`),
        step(
          `${RACERS} agents`,
          `each draw ${pounds(DRAW)}`,
          overspend > 0 ? "exploited" : "refused",
          `${approved} approved, ${pounds(recorded)} settled, ${pounds(overspend)} over the cap`,
        ),
      ],
    },
    mandate: {
      blocked: settled > 0 && settled <= CAP,
      exposedMinor: Math.max(0, settled - CAP),
      codes,
      steps: [
        step(
          `${RACERS} agents`,
          `each draw ${pounds(DRAW)} at once`,
          settled <= CAP ? "refused" : "exploited",
          `${draws.length - codes.length} approved, ${codes.length} refused (${[...new Set(codes)].join(", ")})`,
        ),
      ],
    },
    concurrency: evidence,
  };
}
