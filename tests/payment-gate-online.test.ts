import { describe, expect, test } from "bun:test";
import { AuthorityClientError, createMemoryAuthority, rootRequestDigest, type MandateMinted, type MandateMintResult } from "@sibylline-labs/mandate";
import { createSoftAuthenticator } from "@sibylline-labs/mandate/testing";
import {
  buildPaymentScope,
  createPaymentMandateGate,
  PAYMENT_MANDATE_REGISTRY,
  type PaymentAuthorityLike,
  type PaymentCredentialInput,
} from "@sibylline-labs/mandate-payments";
import { createKeyedQueue } from "../packages/payments/src/gate-online.js";

const NOW = 1_800_000_000;
const usd = (maxCents: number) => buildPaymentScope({ maxCents, currency: "USD" });

const minted = (res: MandateMintResult): MandateMinted => {
  if (res._tag !== "minted") throw new Error(res.code);
  return res;
};

/** root (5000) -> team (1000) -> two agents (1000 each), in the reference Authority. */
async function setup(rootScopes: ReadonlyArray<string> = [usd(5000)]) {
  const authority = createMemoryAuthority({ registry: PAYMENT_MANDATE_REGISTRY, now: () => NOW });
  const passkey = await createSoftAuthenticator();
  authority.registerPasskey(passkey.credentialId, passkey.publicKeyJwk);
  const request = {
    request_id: "01J00000000000000000000704",
    principal: { _tag: "member" as const, member_id: "mem_01J00000000000000000000001" },
    scopes: [...rootScopes],
    iat: NOW,
    exp: NOW + 3600,
    max_depth: 3,
    max_uses: 50,
  };
  const root = minted(await authority.mintRoot({ request, assertion: await passkey.signChallengeContract(await rootRequestDigest(request)) }));
  const under = async (parent: MandateMinted, session: string, maxCents: number, depth: number) => {
    const child = { principal: { _tag: "session" as const, session_id: session }, scopes: [usd(maxCents)], exp: NOW + 1800, max_depth: depth, max_uses: 20 };
    return minted(await authority.mintChild({ parent: parent.handle, session, child }, { _tag: "agent" }));
  };
  const team = await under(root, "ses_lead", 1000, 1);
  const [a, b] = [await under(team, "ses_team", 1000, 0), await under(team, "ses_team", 1000, 0)];

  const byHandle = new Map([root, team, a, b].map((n) => [n.handle, n.mandate_id]));
  const readLeaf = async (handle: string) => authority.node(byHandle.get(handle)!);
  const gateOver = (online: PaymentAuthorityLike) => {
    const gate = createPaymentMandateGate({ online: { authority: online }, now: () => NOW });
    const pay = async (node: MandateMinted, session: string, amountCents: number, line?: ReadonlyArray<MandateMinted>, idempotencyKey?: string) => {
      const credential: PaymentCredentialInput = { kind: "online", handle: node.handle, session, ...(line ? { line: line.map((n) => n.claims) } : {}) };
      const res = await gate.authorize({ rail: "agentcard", operation: "issue", amountCents, currency: "USD", credential, reserveSpend: true, ...(idempotencyKey ? { idempotencyKey } : {}) });
      return res.ok ? "ok" : res.code;
    };
    return { gate, pay };
  };
  const uses = () => authority.node(root.mandate_id)!.uses_spent;
  return { authority, root, team, a, b, readLeaf, gateOver, uses };
}

describe("online payments spend no use on a request the gate can refuse", () => {
  // admits: integration: `use` ran before the local guards, so a duplicate, a revoked root or a full cap each burned one of the holder's uses.
  test("duplicate, over-cap and revoked requests stop before the Authority", async () => {
    const { authority, root, team, a, b, gateOver, uses } = await setup();
    const { gate, pay } = gateOver({ use: authority.use });
    expect(await pay(a, "ses_a", 700, [root, team, a], "order-1")).toBe("ok");
    expect(uses()).toBe(1);
    expect(await pay(a, "ses_a", 100, [root, team, a], "order-1")).toBe("idempotency_conflict");
    expect(await pay(b, "ses_b", 301, [root, team, b], "order-2")).toBe("cap_exceeded");
    await gate.revokeRoot(root.mandate_id);
    expect(await pay(b, "ses_b", 100, [root, team, b], "order-3")).toBe("revoked");
    expect(uses()).toBe(1);
  });

  // admits: integration: both copies of a double-submitted payment pass a check made before the await, and each would spend a use.
  test("copies in flight together spend one use, and a failed first copy does not block the second", async () => {
    const { authority, root, team, a, gateOver, uses } = await setup();
    let failures = 1;
    const { pay } = gateOver({
      use: async (body) => {
        if (failures-- > 0) throw new Error("connection reset");
        return authority.use(body);
      },
    });
    const line = [root, team, a];
    const results = await Promise.all([1, 2, 3].map(() => pay(a, "ses_a", 100, line, "order-1")));
    expect(results).toEqual(["authority_error", "ok", "idempotency_conflict"]);
    expect(uses()).toBe(1);
  });
});

// admits: boundary-io: an Authority call that never answers must not block every later payment with the same key.
test("a call that never settles gives up its place in the queue", async () => {
  const inTurn = createKeyedQueue(5);
  void inTurn("k", () => new Promise(() => {}));
  expect(await inTurn("k", async () => "ran")).toBe("ran");
  expect(await inTurn("k", async () => "ran again")).toBe("ran again");

  // Those that gave up on it together must still go one at a time.
  void inTurn("k", () => new Promise(() => {}));
  let [now, most] = [0, 0];
  const work = async () => {
    most = Math.max(most, (now += 1));
    await new Promise((resolve) => setTimeout(resolve, 0));
    now -= 1;
  };
  await Promise.all([1, 2, 3, 4].map(() => inTurn("k", work)));
  expect(most).toBe(1);
});

describe("every hop of an online line is charged or the payment is refused", () => {
  // admits: integration: only the root and the leaf were charged, so each new agent under a full team mandate brought a fresh cap.
  test("agents share the cap of the mandate between them and the root", async () => {
    const { authority, root, team, a, b, gateOver } = await setup();
    const { pay } = gateOver({ use: authority.use });
    expect(await pay(a, "ses_a", 600, [root, team, a])).toBe("ok");
    expect(await pay(b, "ses_b", 401, [root, team, b])).toBe("cap_exceeded");
    expect(await pay(b, "ses_b", 400, [root, team, b])).toBe("ok");
  });

  // admits: integration: the line comes from the caller, so a widened, shortened or foreign one must not choose its own caps.
  test("a line that is not the mandate's own is refused", async () => {
    const { authority, root, team, a, b, gateOver, uses } = await setup();
    const { gate, pay } = gateOver({ use: authority.use });
    const forged = { ...team, claims: { ...team.claims, scopes: [usd(5000)] } };
    for (const line of [[], [team, a], [root, a], [root, forged, a], [a, team, root]]) {
      expect(await pay(a, "ses_a", 100, line)).toBe("chain_link_broken");
    }
    expect(uses()).toBe(0);
    // Unbroken lines, but of another mandate or with an edited leaf: only the grant can tell.
    const wideLeaf = { ...a, claims: { ...a.claims, scopes: [usd(4000)] } };
    expect(await pay(a, "ses_a", 100, [root, team, b])).toBe("chain_link_broken");
    expect(await pay(a, "ses_a", 100, [root, team, wideLeaf])).toBe("chain_link_broken");
    expect(gate.stateStore.getHopSpent(team.mandate_id, usd(1000))).toBe(0);
  });

  // admits: integration: without a line the gate knows only what the Authority reads back, and must not guess at the rest.
  test("without a line, only a root and a child of a registered root can pay", async () => {
    const { authority, root, team, a, readLeaf, gateOver, uses } = await setup();
    const { gate, pay } = gateOver({ use: authority.use, readLeaf });
    expect(await pay(root, "ses_lead", 100)).toBe("ok");
    expect(await pay(team, "ses_team", 100)).toBe("line_unverified");
    gate.registerRootCap(root.mandate_id, usd(5000), 500);
    expect(await pay(team, "ses_team", 400)).toBe("ok");
    expect(await pay(root, "ses_lead", 101)).toBe("cap_exceeded");
    expect(await pay(a, "ses_a", 1)).toBe("line_unverified");
    await authority.revoke(team.mandate_id);
    expect(await pay(team, "ses_team", 1)).toBe("revoked");
    expect(uses()).toBe(2);
  });

  // admits: algorithmic: a lower registered cap was merged into a wider registered scope and silently dropped.
  test("every registered root cap is enforced", async () => {
    const { authority, root, gateOver, uses } = await setup();
    const { gate, pay } = gateOver({ use: authority.use });
    gate.registerRootCap(root.mandate_id, usd(4000));
    gate.registerRootCap(root.mandate_id, usd(1000), 200);
    // Accepted, these would look like a limit and never be one.
    expect(() => gate.registerRootCap(root.mandate_id, "mandate:payments:spend?max=1000&currency=USD", 200)).toThrow(TypeError);
    expect(() => gate.registerRootCap(root.mandate_id, usd(1000), Number.NaN)).toThrow(TypeError);
    expect(await pay(root, "ses_lead", 201, [root])).toBe("cap_exceeded");
    expect(await pay(root, "ses_lead", 200, [root])).toBe("ok");
    expect(uses()).toBe(1);
  });

  // admits: boundary-io: an Authority that has no read route, fails mid-read or answers nonsense must not cost a use, even for a registered root.
  test("an Authority that cannot describe the handle", async () => {
    const { authority, root, team, gateOver, uses } = await setup();
    const failing = (status: number) => async () => { throw new AuthorityClientError("no", status, `http_${status}`); };
    const cases = [
      [undefined, "line_unverified"],
      [failing(404), "line_unverified"],
      [failing(503), "authority_error"],
      [async () => ({ claims: { id: "x" } }), "authority_error"],
    ] as const;
    for (const [readLeaf, code] of cases) {
      const { gate, pay } = gateOver({ use: authority.use, ...(readLeaf ? { readLeaf } : {}) });
      gate.registerRootCap(root.mandate_id, usd(5000));
      expect(await pay(root, "ses_lead", 100)).toBe(code);
      expect(await pay(team, "ses_team", 100)).toBe(code);
    }
    expect(uses()).toBe(0);
  });
});
