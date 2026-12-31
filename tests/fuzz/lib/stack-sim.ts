/**
 * Seeded schedules through the layers above the ledger: `MandateAuthority`, `CardAuthorizer`, and `PaymentGate`.
 * The first two run in lockstep over the memory and SQLite stores.
 */

import { createMemorySpendStore, createSqlSpendStore, rootRequestDigest, type MandateOfflineProof } from "../../../packages/core/dist/index.js";
import { createMemoryAuthority, type MemoryAuthority } from "../../../packages/core/dist/testing/index.js";
import {
  buildPaymentScope,
  createCardAuthorizer,
  createLedgerSpendHoldStore,
  createPaymentMandateGate,
  PAYMENT_MANDATE_REGISTRY,
  type SpendHoldRequest,
} from "../../../packages/payments/dist/index.js";
import { sqliteStorage } from "../../support/sqlite-storage.js";
import { clientDataFor, forgeAssertion, forgeLink, forgeRoot, authDataFor, NOW, ORIGIN, rootRequest, RP_ID, type Key } from "./forge.js";
import { createRng, type Rng } from "./prng.js";
import type { Recorder } from "./report.js";

const pay = (maxCents: number): string => buildPaymentScope({ maxCents, currency: "USD" });
const codeOf = (r: { readonly _tag: string }): string => ("code" in r ? String(r.code) : r._tag);

interface Node {
  readonly handles: ReadonlyArray<string>;
  readonly ids: ReadonlyArray<string>;
  readonly cap: number;
  readonly depth: number;
  readonly parent: number;
}

/** Two authorities get the same calls. Racing calls ask for equal amounts, so the outcome is a count and not an order. */
export async function authoritySchedule(rec: Recorder, seed: number, [holder]: ReadonlyArray<Key>): Promise<void> {
  const rng = createRng(seed);
  const clock = { now: NOW };
  const stores = [createMemorySpendStore(), createSqlSpendStore(sqliteStorage())];
  const authorities = stores.map((spendStore) => createMemoryAuthority({ registry: PAYMENT_MANDATE_REGISTRY, now: () => clock.now, spendStore, rpId: RP_ID, origin: ORIGIN }));
  const both = async <T>(call: (a: MemoryAuthority, side: number) => Promise<T>): Promise<readonly [T, T]> => [await call(authorities[0]!, 0), await call(authorities[1]!, 1)];
  const same = (name: string, [a, b]: readonly [string, string]): boolean => rec.check(a === b, "authority-parity", seed, () => `${name}: memory ${a}, sqlite ${b}`);

  const cap = rng.int(200, 2_000);
  const request = rootRequest({ scopes: [pay(cap)], max_depth: 8 });
  const wa = await forgeAssertion(holder!, { authData: await authDataFor(RP_ID, 5), clientData: clientDataFor(await rootRequestDigest(request)) });
  const assertion = { credential_id: "Y3JlZA", client_data_json: wa.clientDataJSON, authenticator_data: wa.authenticatorData, signature: wa.signature };
  const roots = await both((a) => {
    a.registerPasskey("Y3JlZA", holder!.jwk);
    return a.mintRoot({ request, assertion });
  });
  if (roots[0]._tag !== "minted" || roots[1]._tag !== "minted") throw new Error(`authority root refused: ${codeOf(roots[0])}`);
  const nodes: Array<Node> = [{ handles: roots.map((r) => (r._tag === "minted" ? r.handle : "")), ids: roots.map((r) => (r._tag === "minted" ? r.mandate_id : "")), cap, depth: 0, parent: -1 }];
  const session = (i: number): string => `sess-${i}`;

  for (let i = rng.int(1, 5); i > 0; i -= 1) {
    const at = rng.int(0, nodes.length - 1);
    const parent = nodes[at]!;
    const childCap = rng.int(50, parent.cap + (rng.chance(0.1) ? 50 : 0));
    const child = { exp: NOW + 3000, max_depth: 7 - parent.depth, max_uses: 900 - parent.depth, scopes: [pay(childCap)], principal: { _tag: "session", session_id: session(at) } } as const;
    const made = await both((a, side) => a.mintChild({ parent: parent.handles[side]!, session: session(at), child }, { _tag: "agent" }));
    same("mintChild", [codeOf(made[0]), codeOf(made[1])]);
    rec.check((made[0]._tag === "minted") === childCap <= parent.cap, "authority-widening", seed, () => `child cap ${childCap} under ${parent.cap}: ${codeOf(made[0])}`);
    if (made[0]._tag === "minted" && made[1]._tag === "minted") {
      nodes.push({ handles: [made[0].handle, made[1].handle], ids: [made[0].mandate_id, made[1].mandate_id], cap: childCap, depth: parent.depth + 1, parent: at });
    }
  }

  const holds: Array<{ readonly node: number; readonly ids: readonly [string, string]; readonly amount: number }> = [];
  const revoked = new Set<number>();
  for (let step = rng.int(4, 12); step > 0; step -= 1) {
    const at = rng.int(0, nodes.length - 1);
    const node = nodes[at]!;
    const roll = rng.next();
    if (roll < 0.5) {
      const racers = rng.chance(0.1) ? 64 : rng.int(1, 8);
      const amount = rng.int(1, Math.ceil(node.cap / rng.pick([1, 2, 5])));
      const raced = await both((a, side) =>
        Promise.all(Array.from({ length: racers }, (_, r) => a.reserveSpend({ handle: node.handles[side]!, session: session(at), scope: pay(amount), idempotency_key: `s${step}-${r}`, ttl_seconds: 600 }))),
      );
      const tally = raced.map((rs) => rs.map(codeOf).sort().join());
      same(`${racers} racing reserves of ${amount}`, [tally[0]!, tally[1]!]);
      rec.hit("authority-race");
      raced[0].forEach((r, i) => {
        const other = raced[1][i]!;
        if (r._tag === "held" && other._tag === "held") holds.push({ node: at, ids: [r.hold.hold_id, other.hold.hold_id], amount });
      });
    } else if (roll < 0.8 && holds.length > 0) {
      const hold = rng.pick(holds);
      const amount = rng.int(1, hold.amount + 1);
      const release = rng.chance(0.3);
      const at2 = nodes[hold.node]!;
      const done = await both((a, side) => {
        const call = { handle: at2.handles[side]!, session: session(hold.node), hold_id: hold.ids[side]! };
        return release ? a.releaseSpend(call) : a.captureSpend({ ...call, amount });
      });
      same(release ? "release" : "capture", [codeOf(done[0]), codeOf(done[1])]);
      for (let n = hold.node; n >= 0; n = nodes[n]!.parent) {
        if (revoked.has(n)) rec.check("code" in done[0] || done[0].replayed, "authority-revoked-money", seed, () => `a hold under revoked node ${n} gave ${codeOf(done[0])}`);
      }
    } else if (roll < 0.9) clock.now += rng.int(1, 700);
    else {
      const ended = await both((a, side) => a.revoke(node.ids[side]!));
      same("revoke", [String(ended[0].revoked.length), String(ended[1].revoked.length)]);
      revoked.add(at);
      rec.hit("authority-revoke");
    }
    for (const n of nodes) {
      const [a, b] = authorities.map((x, side) => x.spend.balance(n.ids[side]!, pay(n.cap)));
      rec.check((a?.settled ?? 0) + (a?.held ?? 0) <= n.cap, "authority-cap", seed, () => `${a?.settled}+${a?.held} over ${n.cap}`);
      same("balance", [`${a?.settled}/${a?.held}`, `${b?.settled}/${b?.held}`]);
    }
  }
}

/**
 * A signed chain whose hops sometimes carry a second scope that also describes every purchase made here.
 * `caps` holds the smallest limit of each hop, which is what its purchases may add up to.
 */
async function paymentChain(rng: Rng, keys: ReadonlyArray<Key>): Promise<{ readonly proof: MandateOfflineProof; readonly caps: ReadonlyArray<number>; readonly uses: ReadonlyArray<number>; readonly holder: Key }> {
  const holder = rng.pick(keys);
  const hops = rng.int(0, 4);
  const grocer = (maxCents: number): string => buildPaymentScope({ maxCents, currency: "USD", mcc: ["5411", "5812"] });
  let general = rng.int(500, 5_000);
  let narrow = rng.chance(0.5) ? rng.int(200, 5_000) : null;
  const scopes = (): Array<string> => rng.shuffle([pay(general), ...(narrow === null ? [] : [grocer(narrow)])]);
  const caps = [Math.min(general, narrow ?? general)];
  const uses = [rng.int(3, 40)];
  let signer = rng.pick(keys);
  const request = rootRequest({ scopes: scopes(), max_depth: hops, max_uses: uses[0]!, cnf: { jwk: signer.jwk }, request_id: `r${rng.int(0, 1e9)}` });
  let proof = await forgeRoot(holder, request);
  let parent: unknown = request;
  for (let i = 1; i <= hops; i += 1) {
    general = rng.int(Math.ceil(general / 2), general);
    narrow = narrow === null || rng.chance(0.2) ? null : rng.int(Math.ceil(narrow / 2), narrow);
    caps.push(Math.min(general, narrow ?? general));
    uses.push(rng.int(1, uses.at(-1)!));
    const next = rng.pick(keys);
    const link = await forgeLink(proof, parent, signer, { iat: NOW, exp: NOW + 3000, max_depth: hops - i, max_uses: uses.at(-1)!, scopes: scopes(), cnf: { jwk: next.jwk } });
    [proof, parent, signer] = [link.proof, link.payload, next];
  }
  return { proof, caps, uses, holder };
}

/** One card's purchases: retransmissions, reused IDs, a store that answers late or not at all, capture, release, revocation. */
export async function cardSchedule(rec: Recorder, seed: number, keys: ReadonlyArray<Key>): Promise<void> {
  const rng = createRng(seed);
  const clock = { now: NOW };
  const chain = await paymentChain(rng, keys);
  const stores = [createMemorySpendStore(), createSqlSpendStore(sqliteStorage())].map((store) => createLedgerSpendHoldStore({ store, now: () => clock.now }));
  let fault: "none" | "throws" | "hangs" = "none";
  let rootId = "";
  const authorizers = stores.map((holds) =>
    createCardAuthorizer({
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      now: () => clock.now,
      holdTtlSeconds: 500,
      holdTimeoutMs: 15,
      receiptKey: { kid: "fuzz", privateKey: keys[0]!.privateKey },
      holds: {
        reserve: (hold: SpendHoldRequest) => {
          rootId = hold.rootId;
          if (fault === "throws") throw new Error("store down");
          return fault === "hangs" ? new Promise<never>(() => undefined) : holds.reserve(hold);
        },
      },
    }),
  );
  /** What the outside world was told: amount approved or captured per authorization. */
  const live = new Map<string, { readonly amount: number; expires: number; state: "held" | "captured" | "released"; cleared: number }>();
  let uses = 0;
  let revoked = false;
  const cap = Math.min(...chain.caps);

  for (let step = rng.int(5, 14); step > 0; step -= 1) {
    const roll = rng.next();
    if (roll < 0.65) {
      const id = `auth-${rng.int(0, 7)}`;
      const prior = live.get(id);
      const amountCents = prior !== undefined && rng.chance(0.6) ? prior.amount : rng.int(1, Math.ceil(cap / rng.pick([1, 2, 4])) + (rng.chance(0.1) ? cap : 0));
      fault = rng.chance(0.06) ? rng.pick(["throws", "hangs"] as const) : "none";
      const input = { request: { authorizationId: id, amountCents, currency: "USD" as const, mcc: "5411" }, proof: chain.proof, enrolledPasskeys: [chain.holder.jwk] };
      const [a, b] = await Promise.all(authorizers.map((x) => x.authorize(input)));
      rec.check(a!.code === b!.code && JSON.stringify(a!.hold) === JSON.stringify(b!.hold), "card-parity", seed, () => `memory ${a!.code} ${JSON.stringify(a!.hold)}, sqlite ${b!.code} ${JSON.stringify(b!.hold)}`);
      rec.hit(`card:${a!.code}`);
      if (fault !== "none") rec.check(a!.code === "hold_unavailable" || !("hold" in a! && a!.approved), "card-fails-closed", seed, () => `store ${fault}: ${a!.code}`);
      if (a!.approved && a!.hold !== null) {
        rec.check(!revoked, "card-after-revocation", seed, () => `${id} approved after the root was revoked`);
        rec.check(a!.hold!.replayed === (prior !== undefined), "card-replay-flag", seed, () => `${id}: replayed=${a!.hold!.replayed}`);
        if (prior === undefined) {
          live.set(id, { amount: amountCents, expires: a!.hold.expiresAt, state: "held", cleared: 0 });
          uses += 1;
        } else rec.check(prior.amount === amountCents, "card-reused-id", seed, () => `${id} approved for ${amountCents} after ${prior.amount}`);
      }
    } else if (roll < 0.85 && live.size > 0) {
      const [id, p] = rng.pick([...live]);
      const amount = rng.int(1, p.amount);
      const release = rng.chance(0.3);
      const done = stores.map((s) => (release ? s.release(rootId, id) : s.capture(rootId, id, amount)));
      const should = p.state === "held" && !revoked && clock.now < p.expires;
      rec.check(done[0] === done[1] && done[0] === should, "card-settlement", seed, () => `${release ? "release" : "capture"} ${id}: ${done.join()}, want ${should}`);
      if (should) [p.state, p.cleared] = release ? ["released", 0] : ["captured", amount];
      rec.hit(release ? "card-release" : "card-capture");
    } else if (roll < 0.95) clock.now += rng.int(1, 300);
    else if (rootId !== "") {
      stores.forEach((s) => s.revokeRoot(rootId));
      revoked = true;
      rec.hit("card-revoke");
    }
    const owed = [...live.values()].reduce((n, p) => n + (p.state === "captured" ? p.cleared : p.state === "held" && !revoked && clock.now < p.expires ? p.amount : 0), 0);
    rec.check(owed <= cap, "card-cap", seed, () => `${owed} promised against a cap of ${cap}`);
    rec.check(uses <= Math.min(...chain.uses), "card-uses", seed, () => `${uses} purchases on ${Math.min(...chain.uses)} uses`);
  }
}

/** Sibling chains under one root through one gate, with reused keys, releases, and revocation. */
export async function gateSchedule(rec: Recorder, seed: number, keys: ReadonlyArray<Key>): Promise<void> {
  const rng = createRng(seed);
  const gate = createPaymentMandateGate({ now: () => NOW, offline: { expectedRpId: RP_ID, expectedOrigin: ORIGIN, allowUnenrolledRoot: true } });
  const chain = await paymentChain(rng, keys);
  const cap = Math.min(...chain.caps);
  const maxUses = Math.min(...chain.uses);
  const spent = new Map<string, number>();
  const usedKeys = new Set<string>();
  let [uses, rootId] = [0, ""];
  for (let step = rng.int(2, 6); step > 0; step -= 1) {
    const amountCents = rng.int(1, Math.ceil(cap / rng.pick([1, 3])));
    const racers = Array.from({ length: rng.int(1, 6) }, () => (rng.chance(0.7) ? `k${rng.int(0, 5)}` : undefined));
    const results = await Promise.all(
      racers.map((idempotencyKey) =>
        gate.authorize({ rail: "agentcard", operation: "x", amountCents, currency: "USD", credential: { kind: "offline", proof: chain.proof }, reserveSpend: true, ...(idempotencyKey === undefined ? {} : { idempotencyKey }) }),
      ),
    );
    results.forEach((r, i) => {
      rec.hit(`gate:${r.ok ? "ok" : r.code}`);
      if (!r.ok) return;
      rootId = r.grant.rootId;
      const key = racers[i];
      if (key !== undefined) {
        rec.check(!usedKeys.has(key), "gate-key-once", seed, () => `${key} authorized twice`);
        usedKeys.add(key);
      }
      spent.set(r.reservationId!, amountCents);
      uses += 1;
    });
    const total = [...spent.values()].reduce((a, b) => a + b, 0);
    rec.check(total <= cap, "gate-cap", seed, () => `${total} reserved against ${cap}`);
    rec.check(uses <= maxUses, "gate-uses", seed, () => `${uses} grants on ${maxUses} uses`);
    if (spent.size > 0 && rng.chance(0.4)) {
      const id = rng.pick([...spent.keys()]);
      gate.releaseReservation(id);
      gate.releaseReservation(id);
      spent.delete(id);
    }
    if (rootId !== "" && rng.chance(0.15)) {
      await gate.revokeRoot(rootId);
      const late = await gate.authorize({ rail: "agentcard", operation: "x", amountCents: 1, currency: "USD", credential: { kind: "offline", proof: chain.proof }, reserveSpend: true });
      rec.check(!late.ok && (late.code === "revoked" || late.code === "exhausted"), "gate-after-revocation", seed, () => JSON.stringify(late));
      rec.hit("gate-revoke");
      return;
    }
  }
}
