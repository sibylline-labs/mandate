/**
 * Deterministic simulation of the spend ledger. A seed becomes a schedule (plain data), and the schedule
 * runs against any store. Every step is compared with the reference model, and its trace can be compared
 * with the trace of another store or another runtime.
 */

import { createRng } from "../lib/prng.ts";
import { createLedgerModel } from "./ledger-model.mjs";

const T0 = 1_790_000_000;
const MAX_DEPTH = 8;

const REGISTRY = {
  "spend:authorize": {
    params: { max: { type: "int", required: true, min: 1, max: Number.MAX_SAFE_INTEGER } },
    role_eligible: false,
    enforcement_locus: "server",
    move_grace: null,
    internal: false,
    defaults: {},
    template: "Spend up to {max} minor units",
  },
};
const scopeOf = (max) => `mandate:spend:authorize?max=${max}`;

function generateTree(rng) {
  const tree = [{ id: "m0", parent: -1, max: rng.int(200, 5_000), exp: T0 + rng.int(300, 3_000) }];
  const depth = [0];
  const nodes = rng.int(1, 14);
  // Half the trees grow from the newest node, which is what reaches full depth.
  const deep = rng.chance(0.5);
  for (let i = 1; i < nodes; i += 1) {
    const parent = deep && rng.chance(0.8) ? i - 1 : rng.int(0, i - 1);
    if (depth[parent] >= MAX_DEPTH) continue;
    const up = tree[parent];
    if (up === undefined) continue;
    depth[tree.length] = depth[parent] + 1;
    tree.push({ id: `m${tree.length}`, parent, max: rng.int(Math.ceil(up.max / 4), up.max), exp: up.exp - (rng.chance(0.3) ? rng.int(0, 200) : 0) });
  }
  return tree;
}

/** The ops one buyer would send, in order, with the retries and duplicates a lossy network adds. */
function buyerOps(rng, p, purchase) {
  const actor = `buyer-${p}`;
  const ops = [{ op: "reserve", actor, p }];
  if (rng.chance(0.3)) ops.push({ op: "reserve", actor, p, fault: "duplicate" });
  if (rng.chance(0.12)) ops.push({ op: "reserve", actor, p, amount: purchase.amount + rng.int(1, 9), fault: "mutated-retry" });
  const end = rng.next();
  if (end < 0.12) return ops; // the buyer died: only expiry frees the hold
  if (end < 0.25) {
    ops.push({ op: "release", actor, p });
    if (rng.chance(0.5)) ops.push({ op: rng.pick(["release", "capture"]), actor, p, fault: "duplicate" });
    return ops;
  }
  const amount = rng.chance(0.35) ? rng.int(1, purchase.amount) : undefined;
  if (rng.chance(0.08)) ops.push({ op: "capture", actor, p, amount: purchase.amount + 1, fault: "over-capture" });
  if (rng.chance(0.05)) ops.push({ op: "capture", actor, p, amount: rng.pick([0, -1, 0.5]), fault: "malformed-amount" });
  ops.push({ op: "capture", actor, p, ...(amount === undefined ? {} : { amount }) });
  if (rng.chance(0.3)) ops.push({ op: "capture", actor, p, ...(amount === undefined ? {} : { amount }), fault: "duplicate" });
  if (rng.chance(0.15)) ops.push({ op: rng.pick(["release", "capture"]), actor, p, fault: "late-conflict" });
  return ops;
}

export function generateSchedule(seed) {
  const rng = createRng(seed);
  const tree = generateTree(rng);
  const racers = rng.chance(0.05) ? rng.int(33, 64) : rng.int(2, 14);
  const purchases = Array.from({ length: racers }, (_, i) => {
    const node = rng.int(0, tree.length - 1);
    const share = rng.pick([1, 2, 3, 6, 12]);
    // Two buyers can share a key on different mandates: keys are scoped to the presented mandate.
    return { key: rng.chance(0.1) ? "shared" : `k${i}`, node, amount: rng.int(1, Math.max(1, Math.ceil(tree[node].max / share))), ttl: rng.int(5, 400) };
  });
  const queues = purchases.map((purchase, p) => buyerOps(rng, p, purchase));
  const ops = [];
  if (rng.chance(0.03)) {
    // More overdue holds than one sweep may end.
    ops.push({ op: "flood", actor: "attacker", node: rng.int(0, tree.length - 1), count: rng.int(101, 140), fault: "micro-hold-flood" });
    ops.push({ op: "clock", actor: "host", delta: 30, fault: "clock-forward" });
  }
  while (queues.length > 0) {
    if (rng.chance(0.1)) ops.push({ op: "clock", actor: "host", delta: rng.int(1, 150), fault: "clock-forward" });
    if (rng.chance(0.04)) ops.push({ op: "clock", actor: "host", delta: -rng.int(1, 120), fault: "clock-backward" });
    if (rng.chance(0.03)) ops.push({ op: "expire", actor: "sweeper", amount: rng.pick([1, 3, 100, 5_000]) });
    if (rng.chance(0.012)) ops.push({ op: "revoke", actor: "owner", node: rng.int(0, tree.length - 1), fault: "mid-flight-revocation" });
    if (rng.chance(0.01)) ops.push({ op: "malformed", actor: "attacker", amount: rng.int(0, 5) });
    const i = rng.int(0, queues.length - 1);
    ops.push(queues[i].shift());
    if (queues[i].length === 0) queues.splice(i, 1);
  }
  return { seed, tree, purchases, ops };
}

/** Deliberate defects, used to show that the simulation finds real ones. */
const FAULT_WRAPS = {
  "ignore-revocation": (s) => ({ ...s, isRevoked: () => false, listActiveOn: () => [] }),
  "leak-on-release": (s) => ({
    ...s,
    putBucket: (b) => s.putBucket({ ...b, held: Math.max(b.held, s.getBucket(b.mandate_id, b.scope)?.held ?? 0) }),
  }),
  "skip-ancestor": (s) => ({
    ...s,
    getBucket: (id, scope) => {
      const b = s.getBucket(id, scope);
      return b !== undefined && id === "m0" ? { ...b, held: 0, settled: 0 } : b;
    },
  }),
  "never-expire": (s) => ({ ...s, listDue: () => [] }),
};
export const FAULTS = Object.keys(FAULT_WRAPS);
export const faultyStore = (store, fault) => FAULT_WRAPS[fault](store);

const MALFORMED = [
  (plan) => ({ plan: { ...plan, amount: 0 }, idempotency_key: "bad" }),
  (plan) => ({ plan: { ...plan, budgets: [] }, idempotency_key: "bad" }),
  (plan) => ({ plan, idempotency_key: "has space" }),
  (plan) => ({ plan, idempotency_key: "bad", ttl_seconds: 2_678_401 }),
  (plan) => ({ plan: { ...plan, budgets: [plan.budgets[0], plan.budgets[0]] }, idempotency_key: "bad" }),
  (plan) => ({ plan: { ...plan, amount: Number.MAX_SAFE_INTEGER + 1 }, idempotency_key: "bad" }),
];

function hash(lines) {
  let [a, b] = [0xdeadbeef, 0x41c6ce57];
  for (const line of lines) {
    for (let i = 0; i <= line.length; i += 1) {
      const ch = i === line.length ? 10 : line.charCodeAt(i);
      a = Math.imul(a ^ ch, 0x9e3779b1);
      b = Math.imul(b ^ ch, 0x5f356495);
    }
  }
  return (a >>> 0).toString(16).padStart(8, "0") + (b >>> 0).toString(16).padStart(8, "0");
}

export function runSchedule(m, { tree, purchases, ops }, store) {
  const clock = { now: T0 };
  let ids = 0;
  const ledger = m.createSpendLedger({ store, now: () => clock.now, newId: () => `h${(ids += 1)}` });
  const model = createLedgerModel(tree);
  const holdIds = new Map();
  const trace = [];
  const violations = [];
  const hazards = {};
  const lineOf = (node) => (node < 0 ? [] : [...lineOf(tree[node].parent), tree[node]]);
  const planOf = (node, amount) =>
    m.planSpend(lineOf(node).map((n) => ({ id: n.id, exp: n.exp, scopes: [scopeOf(n.max)] })), scopeOf(amount), { registry: REGISTRY });
  const show = (r) => (r._tag === "refused" ? r.code : `${r._tag}:${r.replayed ? "replayed" : "new"}`);
  const isBelow = (node, root) => node === root || (node >= 0 && isBelow(tree[node].parent, root));
  const reserve = (purchase) => {
    const plan = planOf(purchase.node, purchase.amount);
    // `planSpend` returns null only when the amount is over a cap on the line.
    if (plan === null) return ["not_plannable", "not_plannable"];
    const res = ledger.reserve({ plan, idempotency_key: purchase.key, ttl_seconds: purchase.ttl });
    if (res._tag === "held") holdIds.set(`${purchase.node}/${purchase.key}`, res.hold.hold_id);
    return [show(res), model.reserve(purchase, clock.now)];
  };

  const apply = (o) => {
    const purchase = o.p === undefined ? undefined : purchases[o.p];
    const holdId = purchase && (holdIds.get(`${purchase.node}/${purchase.key}`) ?? "none");
    switch (o.op) {
      case "reserve":
        return reserve({ ...purchase, amount: o.amount ?? purchase.amount });
      case "capture":
        return [show(ledger.capture({ hold_id: holdId, ...(o.amount === undefined ? {} : { amount: o.amount }) })), model.capture(purchase, o.amount, clock.now)];
      case "release":
        return [show(ledger.release(holdId)), model.release(purchase, clock.now)];
      case "expire":
        return [String(ledger.expire(o.amount).length), String(model.expire(clock.now, o.amount))];
      case "clock":
        clock.now += o.delta;
        return ["tick", "tick"];
      case "revoke": {
        const below = tree.map((_, i) => i).filter((i) => isBelow(i, o.node));
        return [String(ledger.revoke(below.map((i) => tree[i].id)).length), String(model.revoke(below))];
      }
      case "flood": {
        const seen = Array.from({ length: o.count }, (_, i) => reserve({ key: `flood${i}`, node: o.node, amount: 1, ttl: 20 }));
        return [seen.map(([got]) => got).join(), seen.map(([, want]) => want).join()];
      }
      case "malformed":
        return [show(ledger.reserve(MALFORMED[o.amount](planOf(0, 1)))), "invalid_spend"];
      default:
        throw new Error(`unknown op ${o.op}`);
    }
  };

  for (const [step, o] of ops.entries()) {
    let got;
    let want;
    try {
      [got, want] = apply(o);
    } catch (error) {
      [got, want] = [`threw ${error instanceof Error ? error.message : error}`, "no throw"];
    }
    const balances = tree.map((n, i) => {
      const b = ledger.balance(n.id, scopeOf(n.max)) ?? { settled: 0, held: 0 };
      if (b.settled + b.held > n.max) violations.push(`cap-exceeded: step ${step} ${n.id} at ${b.settled + b.held} of ${n.max}`);
      if (b.settled !== model.settled(i) || b.held !== model.held(i)) {
        violations.push(`balance-mismatch: step ${step} ${o.op} ${n.id} settled ${b.settled} held ${b.held}, model ${model.settled(i)} ${model.held(i)}`);
      }
      return `${b.settled}/${b.held}`;
    });
    if (got !== want) violations.push(`result-mismatch: step ${step} ${o.op} got ${got}, model ${want}`);
    if (ledger.nextExpiry() !== model.nextExpiry()) violations.push(`next-expiry-mismatch: step ${step} ${o.op}`);
    trace.push(`${o.op} ${got} ${balances.join(" ")}`);
    const name = o.op === "flood" || o.op === "expire" || o.op === "revoke" ? o.op : `${o.op}:${got}`;
    hazards[name] = (hazards[name] ?? 0) + 1;
    if (o.fault !== undefined) hazards[o.fault] = (hazards[o.fault] ?? 0) + 1;
    if (violations.length > 0) break;
  }
  const depth = Math.max(...tree.map((_, i) => lineOf(i).length - 1));
  hazards[`depth-${depth}`] = 1;
  if (purchases.length > 32) hazards["over-32-racers"] = 1;
  return { trace, digest: hash(trace), violations, hazards };
}

export const runLedgerSeed = (m, seed, store) => runSchedule(m, generateSchedule(seed), store);

/** Delete ops in ever smaller chunks until no single op can go and the schedule still fails. */
export function shrinkSchedule(schedule, fails) {
  let ops = [...schedule.ops];
  for (let size = Math.max(1, ops.length >> 1); ; ) {
    let removed = false;
    for (let at = 0; at < ops.length; ) {
      const candidate = [...ops.slice(0, at), ...ops.slice(at + size)];
      if (fails({ ...schedule, ops: candidate })) {
        ops = candidate;
        removed = true;
      } else at += size;
    }
    if (size > 1) size >>= 1;
    else if (!removed) return { ...schedule, ops };
  }
}
