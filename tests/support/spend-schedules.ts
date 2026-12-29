/**
 * Seeded racing spend schedules: several clients on one delegation tree, with duplicate retries,
 * dropped responses, a host clock that jumps both ways, and revocation arriving mid-checkout.
 *
 * The oracle counts cleared money from what the clients were told and compares it with the
 * ledger's settled balance. Only the amounts still on hold are read from the ledger.
 */

import type { MandateRegistry, SpendLedgerStore, SpendPlan } from "../../packages/core/src/index.js";
import { createSpendLedger, planSpend } from "../../packages/core/src/index.js";

export const SPEND_REGISTRY: MandateRegistry = {
  "spend:authorize": {
    params: {
      max: { type: "int", required: true, min: 1, max: Number.MAX_SAFE_INTEGER },
      currency: { type: "set", required: true, values: ["EUR", "USD"] },
    },
    role_eligible: false,
    enforcement_locus: "server",
    move_grace: null,
    internal: false,
    defaults: {},
    template: "Spend up to {max} minor units in {currency}",
  },
};
export const spendScope = (max: number, currency = "USD"): string => `mandate:spend:authorize?currency=${currency}&max=${max}`;

const T0 = 1_760_000_000;

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), a | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
}

export interface ScheduleReport {
  readonly violations: ReadonlyArray<string>;
  readonly counts: Readonly<Record<string, number>>;
}

interface Purchase {
  readonly key: string;
  readonly plan: SpendPlan;
}

interface World {
  readonly rand: () => number;
  readonly clock: { now: number };
  readonly tree: ReadonlyArray<{ readonly id: string; readonly max: number }>;
  readonly clients: ReadonlyArray<Purchase>;
  readonly revokeAt: number;
  readonly revokeId: string;
}

function worldOf(seed: number): World {
  const rand = mulberry32(seed);
  const int = (lo: number, hi: number): number => lo + Math.floor(rand() * (hi - lo + 1));
  const rootMax = int(300, 1000);
  const claims = (id: string, max: number) => ({ id, exp: T0 + 600, scopes: [spendScope(max)] });
  const root = claims("root", rootMax);
  const kids = ["a", "b"].map((id) => claims(id, int(100, rootMax)));
  const clients = Array.from({ length: int(3, 8) }, (_, i) => {
    const kid = kids[int(0, 1)]!;
    const cap = Number(/max=(\d+)/.exec(kid.scopes[0]!)![1]);
    const line = rand() < 0.2 ? [root] : [root, kid];
    const plan = planSpend(line, spendScope(int(50, cap)), { registry: SPEND_REGISTRY });
    if (plan === null) throw new Error("schedule: spend must be covered");
    return { key: `buy-${i}`, plan };
  });
  const tree = [root, ...kids].map((n) => ({ id: n.id, max: Number(/max=(\d+)/.exec(n.scopes[0]!)![1]) }));
  return { rand, clock: { now: T0 }, tree, clients, revokeAt: rand() < 0.5 ? int(1, 30) : -1, revokeId: tree[int(0, 2)]!.id };
}

/** What the outside world saw: money cleared per hop, and what had been revoked by then. */
function oracleOf(world: World) {
  const cleared = new Map(world.tree.map((n) => [n.id, 0]));
  const revoked = new Set<string>();
  const paid = new Set<string>();
  const violations: Array<string> = [];
  return {
    revoked,
    violations,
    clear: ({ key, plan }: Purchase, amount: number): void => {
      if (paid.has(key)) violations.push(`${key} cleared twice`);
      paid.add(key);
      for (const { mandate_id } of plan.budgets) {
        if (revoked.has(mandate_id)) violations.push(`${key} cleared after ${mandate_id} was revoked`);
        cleared.set(mandate_id, cleared.get(mandate_id)! + amount);
      }
    },
    check: (heldOn: (id: string, max: number) => number): void => {
      for (const { id, max } of world.tree) {
        const total = cleared.get(id)! + heldOn(id, max);
        if (total > max) violations.push(`${id} at ${total} of ${max}`);
      }
    },
    cleared,
  };
}

/** Interleave the clients' steps in a seeded order until each one is done. */
function interleave(world: World, clients: ReadonlyArray<Generator<void>>, onTick: (tick: number) => void): void {
  const running = [...clients];
  for (let tick = 0; running.length > 0; tick += 1) {
    onTick(tick);
    const i = Math.floor(world.rand() * running.length);
    if (running[i]!.next().done) running.splice(i, 1);
  }
}

export function runHoldSchedule(seed: number, store: SpendLedgerStore): ScheduleReport {
  const world = worldOf(seed);
  const { rand, clock } = world;
  const oracle = oracleOf(world);
  const counts: Record<string, number> = {};
  const count = (name: string): void => { counts[name] = (counts[name] ?? 0) + 1; };
  let nextId = 0;
  const ledger = createSpendLedger({ store, now: () => clock.now, newId: () => `hold-${(nextId += 1)}` });

  function* client(purchase: Purchase): Generator<void> {
    const { key, plan } = purchase;
    let holdId: string | null = null;
    let expiresAt = 0;
    for (let attempt = 0; attempt < 3 && holdId === null; attempt += 1) {
      const res = ledger.reserve({ plan, idempotency_key: key, ttl_seconds: 60 });
      count(res._tag === "refused" ? res.code : res.replayed ? "reserve_replayed" : "reserved");
      if (res._tag === "held" && plan.budgets.some((b) => oracle.revoked.has(b.mandate_id))) oracle.violations.push(`${key} held after revocation`);
      yield;
      if (res._tag === "refused") return;
      expiresAt = res.hold.expires_at;
      if (rand() < 0.7) holdId = res.hold.hold_id; // otherwise the response was dropped
    }
    if (holdId === null) return; // the client died; only expiry can free this hold
    if (rand() < 0.15) {
      count(ledger.release(holdId)._tag);
      return;
    }
    const amount = rand() < 0.3 ? Math.ceil(plan.amount / 2) : plan.amount;
    for (let sends = rand() < 0.4 ? 2 : 1; sends > 0; sends -= 1) {
      const res = ledger.capture({ hold_id: holdId, amount });
      count(res._tag === "refused" ? `capture_${res.code}` : res.replayed ? "capture_replayed" : "captured");
      if (res._tag === "captured" && !res.replayed) {
        if (clock.now >= expiresAt) oracle.violations.push(`${key} cleared after its hold expired`);
        oracle.clear(purchase, amount);
      }
      yield;
    }
  }

  // Two copies of some clients share a key, as a retry storm does.
  const clients = world.clients.flatMap((p) => (rand() < 0.3 ? [client(p), client(p)] : [client(p)]));
  interleave(world, clients, (tick) => {
    if (rand() < 0.15) clock.now += Math.floor(rand() * 120) - 40;
    if (rand() < 0.05) ledger.expire();
    if (tick === world.revokeAt) {
      oracle.revoked.add(world.revokeId);
      for (const hold of ledger.revoke([world.revokeId])) count(`ended_${hold.status}`);
    }
    oracle.check((id, max) => ledger.balance(id, spendScope(max))?.held ?? 0);
  });
  oracle.check((id, max) => ledger.balance(id, spendScope(max))?.held ?? 0);
  for (const { id, max } of world.tree) {
    const settled = ledger.balance(id, spendScope(max))?.settled ?? 0;
    if (settled !== oracle.cleared.get(id)) oracle.violations.push(`${id} settled ${settled}, cleared ${oracle.cleared.get(id)}`);
  }
  return { violations: oracle.violations, counts };
}

/** The unsafe design holds replace: read the balance, wait on the rail, then charge. */
export function runCheckThenChargeSchedule(seed: number): ScheduleReport {
  const world = worldOf(seed);
  const oracle = oracleOf(world);
  function* client(purchase: Purchase): Generator<void> {
    const { plan } = purchase;
    if (plan.budgets.some((b) => oracle.revoked.has(b.mandate_id) || oracle.cleared.get(b.mandate_id)! + plan.amount > b.max)) return;
    yield;
    oracle.clear(purchase, plan.amount);
  }
  interleave(world, world.clients.map(client), (tick) => {
    if (tick === world.revokeAt) oracle.revoked.add(world.revokeId);
    oracle.check(() => 0);
  });
  oracle.check(() => 0);
  return { violations: oracle.violations, counts: {} };
}
