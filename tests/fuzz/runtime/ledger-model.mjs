/**
 * Reference model of the spend ledger, written from its documented contract and sharing no code with it.
 * It keeps only the list of holds and derives every balance from them, where the ledger stores running totals.
 */

const SWEEP_MAX = 100;
const ENDED = { captured: "hold_not_active", released: "hold_not_active", expired: "hold_expired", revoked: "revoked" };

export function createLedgerModel(tree) {
  const holds = [];
  const revoked = new Set();
  const lineOf = (node) => (node < 0 ? [] : [...lineOf(tree[node].parent), node]);
  const sum = (node, of) => holds.reduce((n, h) => (h.line.includes(node) ? n + of(h) : n), 0);
  const settled = (node) => sum(node, (h) => h.captured);
  const held = (node) => sum(node, (h) => (h.status === "active" ? h.amount : 0));
  const sweep = (now, limit) => {
    const due = holds.filter((h) => h.status === "active" && h.expires <= now).sort((a, b) => a.expires - b.expires);
    for (const h of due.slice(0, limit)) h.status = "expired";
    return Math.min(due.length, limit);
  };
  /** Refusal code of a hold that cannot be used, or `null`. */
  const dead = (h, now) => {
    if (h.status === "active" && h.line.some((n) => revoked.has(n))) h.status = "revoked";
    if (h.status === "active" && now >= h.expires) h.status = "expired";
    return h.status === "active" ? null : ENDED[h.status];
  };

  return {
    settled,
    held,
    touched: (node) => holds.some((h) => h.line.includes(node)),
    nextExpiry: () => holds.reduce((min, h) => (h.status === "active" && (min === null || h.expires < min) ? h.expires : min), null),
    reserve: ({ key, node, amount, ttl }, now) => {
      const line = lineOf(node);
      const prior = holds.find((h) => h.node === node && h.key === key);
      if (prior !== undefined) {
        // Terms are compared before the hold's state, so a changed retry is a conflict however the hold ended.
        if (prior.amount !== amount) return "idempotency_conflict";
        return dead(prior, now) ?? "held:replayed";
      }
      if (line.some((n) => revoked.has(n))) return "revoked";
      const exp = Math.min(...line.map((n) => tree[n].exp));
      if (now >= exp) return "expired";
      sweep(now, SWEEP_MAX);
      if (line.some((n) => settled(n) + held(n) + amount > tree[n].max)) return "cap_exceeded";
      holds.push({ key, node, line, amount, captured: 0, status: "active", expires: Math.min(now + ttl, exp) });
      return "held:new";
    },
    capture: ({ key, node }, amount, now) => {
      const h = holds.find((x) => x.node === node && x.key === key);
      if (h === undefined) return "unknown_hold";
      const want = amount ?? h.amount;
      if (!Number.isSafeInteger(want) || want < 1) return "invalid_spend";
      if (h.status === "captured" && h.captured === want) return "captured:replayed";
      const refusal = dead(h, now);
      if (refusal !== null) return refusal;
      if (want > h.amount) return "capture_exceeds_hold";
      h.status = "captured";
      h.captured = want;
      return "captured:new";
    },
    release: ({ key, node }, now) => {
      const h = holds.find((x) => x.node === node && x.key === key);
      if (h === undefined) return "unknown_hold";
      if (h.status === "released") return "released:replayed";
      const refusal = dead(h, now);
      if (refusal !== null) return refusal;
      h.status = "released";
      return "released:new";
    },
    expire: (now, limit) => sweep(now, Math.min(limit, SWEEP_MAX)),
    revoke: (nodes) => {
      for (const n of nodes) revoked.add(n);
      let ended = 0;
      for (const h of holds) {
        if (h.status === "active" && h.line.some((n) => nodes.includes(n))) {
          h.status = "revoked";
          ended += 1;
        }
      }
      return ended;
    },
  };
}
