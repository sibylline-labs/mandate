import { expect, test } from "bun:test";
import { mandateNodeRevokedEvent, parseMandateWakeRecord } from "../packages/core/src/index.js";

const ORG = "01J00000000000000000000000";
const NODE = "01J00000000000000000000001";
const ROOT = "01J00000000000000000000002";
const input = {
  org_id: `org_${ORG}`,
  mandate_id: NODE,
  root_id: ROOT,
  actor: "mem_1",
  actor_trust: "operator" as const,
  url: `https://authority.example.com/mandates/${NODE}`,
  at: 1_760_000_000,
};

// admits: boundary-io: pins the wire bytes other queue consumers decode.
test("a revoked node has a stable wire form", () => {
  expect(mandateNodeRevokedEvent(input)).toEqual({
    record: "bus@1",
    org_id: ORG,
    bus: {
      envelope: "bus-envelope@1",
      type: "mandate.node",
      action: "revoked",
      subjects: [`mandate:node:${NODE}`],
      actor: "mem_1",
      actor_trust: "operator",
      url: `https://authority.example.com/mandates/${NODE}`,
      occurred_at: "2025-10-09T08:53:20.000Z",
      delivery_id: `mandate:node:${NODE}:revoked`,
      facts: { mandate_id: NODE, root_id: ROOT },
    },
  });
  expect(mandateNodeRevokedEvent({ ...input, actor: "_odd name" }).bus.actor).toBe("unknown");
  expect(mandateNodeRevokedEvent({ ...input, actor: `mct_${"a".repeat(43)}` }).bus.actor).toBe("unknown");
  expect(() => mandateNodeRevokedEvent({ ...input, url: `https://a.example.com/mnd_${ORG}_x` })).toThrow(TypeError);
});

// admits: boundary-io: a hostile or future queue body; a record whose fields disagree must not wake the wrong waiter.
test("the parser refuses disagreeing records and drops unknown fields", () => {
  const good = mandateNodeRevokedEvent({ ...input, at: input.at + 0.123 });
  const edit = (bus: Record<string, unknown>, top: Record<string, unknown> = {}): unknown => ({ ...good, ...top, bus: { ...good.bus, ...bus } });
  expect(parseMandateWakeRecord(edit({ later: true, facts: { ...good.bus.facts, later: "x" } }))).toEqual(good);
  const hostile: ReadonlyArray<unknown> = [
    null,
    "bus@1",
    { ...good, bus: null },
    edit({}, { record: "bus@2" }),
    edit({}, { org_id: "org_1" }),
    edit({ type: "mandate.request" }),
    edit({ type: "constructor" }),
    edit({ action: "signed" }),
    edit({ subjects: [`mandate:node:${ROOT}`] }),
    edit({ delivery_id: `mandate:node:${ROOT}:revoked` }),
    edit({ actor: 7 }),
    edit({ actor: `mnd_${ORG}_${"a".repeat(43)}` }),
    edit({ actor_trust: "root" }),
    edit({ occurred_at: "yesterday" }),
    edit({ url: "javascript:alert(1)" }),
    edit({ facts: { mandate_id: NODE } }),
  ];
  for (const raw of hostile) expect([raw, parseMandateWakeRecord(raw)]).toEqual([raw, null]);
});
