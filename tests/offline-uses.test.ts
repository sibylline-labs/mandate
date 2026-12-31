import { beforeAll, describe, expect, test } from "bun:test";
import {
  attenuateOfflineProof,
  exportPublicJwk,
  generateP256KeyPair,
  type MandateOfflineProof,
} from "@sibylline-labs/mandate";
import { createSoftAuthenticator, type SoftAuthenticator } from "@sibylline-labs/mandate/testing";
import { createMandateVerifier } from "@sibylline-labs/mandate-executor/core";
import { createMcpMandateMiddleware } from "@sibylline-labs/mandate-mcp";

const NOW = 1_800_000_000;
const RP_ID = "uses.example";
const ORIGIN = "https://uses.example";
const SCOPE = "mandate:browser:act?ops=read&origin=docs.example";
const SIGN_URL = "https://signer.example/sign";

interface Clock {
  now: number;
}
interface Outcome {
  readonly code: string;
  readonly signUrl: string | null;
}
type Call = (proof: MandateOfflineProof) => Promise<Outcome>;
type Subject = (clock: Clock, maxLocalUseEntries?: number) => Call;

const offlineOptions = (maxLocalUseEntries?: number) => ({
  expectedRpId: RP_ID,
  expectedOrigin: ORIGIN,
  enrolledRootKeys: [authenticator.publicKeyJwk],
  ...(maxLocalUseEntries !== undefined ? { maxLocalUseEntries } : {}),
});

const SUBJECTS: ReadonlyArray<readonly [string, Subject]> = [
  ["mandate-mcp", (clock, max) => {
    const mw = createMcpMandateMiddleware({
      scopeMapper: () => SCOPE, now: () => clock.now, offline: offlineOptions(max), signUrl: SIGN_URL,
    });
    return async (proof) => {
      const res = await mw.verify({ name: "read", arguments: {}, _meta: { mandate: proof } });
      return res.ok ? { code: "ok", signUrl: null } : { code: res.code, signUrl: res.required.sign_url };
    };
  }],
  ["mandate-executor", (clock, max) => {
    const verifier = createMandateVerifier({ now: () => clock.now, offline: offlineOptions(max), signUrl: SIGN_URL });
    return async (proof) => {
      const res = await verifier.verify({
        toolName: "read",
        requiredScope: SCOPE,
        extracted: { present: true, credential: { kind: "offline", proof }, rawSecrets: [] },
      });
      return res.ok ? { code: "ok", signUrl: null } : { code: res.code, signUrl: res.required.sign_url };
    };
  }],
];

interface Hop {
  readonly proof: MandateOfflineProof;
  readonly privateKey: CryptoKey;
}

let authenticator: SoftAuthenticator;
let rootSeq = 0;

async function mintRoot(terms: { readonly maxDepth: number; readonly maxUses: number; readonly exp?: number }): Promise<Hop> {
  const keys = await generateP256KeyPair();
  rootSeq += 1;
  const proof = await authenticator.signRootProof({
    request_id: `01J0000000000000000000${String(rootSeq).padStart(4, "0")}`,
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
    iat: NOW - 60,
    exp: terms.exp ?? NOW + 3600,
    max_depth: terms.maxDepth,
    max_uses: terms.maxUses,
    scopes: [SCOPE],
    cnf: { jwk: await exportPublicJwk(keys.publicKey) },
  });
  return { proof, privateKey: keys.privateKey };
}

/** Delegate to a fresh key, so every child has its own digest even when its terms repeat. */
async function mintChild(parent: Hop, terms: { readonly maxDepth: number; readonly maxUses: number }): Promise<Hop> {
  const keys = await generateP256KeyPair();
  const child = await attenuateOfflineProof(
    parent.proof,
    parent.privateKey,
    {
      scopes: [SCOPE],
      max_depth: terms.maxDepth,
      max_uses: terms.maxUses,
      iat: NOW - 30,
      cnf: { jwk: await exportPublicJwk(keys.publicKey) },
    },
    { now: NOW },
  );
  if (!child.ok) throw new Error(`attenuate failed: ${child.code}`);
  return { proof: child.proof, privateKey: keys.privateKey };
}

beforeAll(async () => {
  authenticator = await createSoftAuthenticator({ rpId: RP_ID, origin: ORIGIN });
});

describe.each(SUBJECTS)("offline max_uses in %s", (_name, subject) => {
  // admits: algorithmic: a child with a fresh key has a fresh chain digest, and must still draw on its root's budget; no type sees counts.
  test("sibling children cannot multiply a single-use root", async () => {
    const call = subject({ now: NOW });
    const root = await mintRoot({ maxDepth: 1, maxUses: 1 });
    const first = await mintChild(root, { maxDepth: 0, maxUses: 1 });
    const second = await mintChild(root, { maxDepth: 0, maxUses: 1 });

    expect((await call(first.proof)).code).toBe("ok");
    expect((await call(second.proof)).code).toBe("exhausted");
    expect((await call(root.proof)).code).toBe("exhausted");
  });

  // admits: algorithmic: a spent intermediate hop must refuse its children without charging the root or the refused leaf.
  test("an exhausted intermediate hop refuses without charging any other hop", async () => {
    const call = subject({ now: NOW });
    const root = await mintRoot({ maxDepth: 2, maxUses: 3 });
    const mid = await mintChild(root, { maxDepth: 1, maxUses: 1 });
    const leaf = await mintChild(mid, { maxDepth: 0, maxUses: 1 });
    const siblingLeaf = await mintChild(mid, { maxDepth: 0, maxUses: 1 });

    expect((await call(leaf.proof)).code).toBe("ok");
    for (let i = 0; i < 3; i += 1) expect((await call(siblingLeaf.proof)).code).toBe("exhausted");

    // The three refusals left the root's two remaining uses in place.
    expect((await call(root.proof)).code).toBe("ok");
    expect((await call(root.proof)).code).toBe("ok");
    expect((await call(root.proof)).code).toBe("exhausted");
  });

  // admits: integration: calls interleave across real WebCrypto awaits, so the check and the charge must be one synchronous step.
  test("concurrent children of one root are granted exactly max_uses times", async () => {
    const call = subject({ now: NOW });
    const root = await mintRoot({ maxDepth: 2, maxUses: 2 });
    const children = await Promise.all(Array.from({ length: 8 }, () => mintChild(root, { maxDepth: 1, maxUses: 1 })));
    const codes = (await Promise.all(children.map((child) => call(child.proof)))).map((o) => o.code);

    expect(codes.filter((code) => code === "ok")).toHaveLength(2);
    expect(codes.filter((code) => code === "exhausted")).toHaveLength(6);
  });

  // admits: algorithmic: evicting a live counter to make room would reopen a spent budget; only expired counters may go.
  test("a full store refuses new hops, keeps live counters, and frees expired ones", async () => {
    const clock = { now: NOW };
    const call = subject(clock, 2);
    const shortLived = await mintRoot({ maxDepth: 0, maxUses: 1, exp: NOW + 10 });
    const longLived = await mintRoot({ maxDepth: 0, maxUses: 2 });
    const newcomer = await mintRoot({ maxDepth: 0, maxUses: 1 });

    expect((await call(shortLived.proof)).code).toBe("ok");
    expect((await call(longLived.proof)).code).toBe("ok");

    expect(await call(newcomer.proof)).toEqual({ code: "offline_use_capacity", signUrl: null });
    expect((await call(shortLived.proof)).code).toBe("exhausted");

    clock.now = NOW + 10;
    expect((await call(newcomer.proof)).code).toBe("ok");
    expect((await call(longLived.proof)).code).toBe("ok");
    expect((await call(longLived.proof)).code).toBe("exhausted");
  });

  // admits: algorithmic: a call that read the clock before expiry can charge after another call pruned its counter, which must not restart at zero.
  test("a spent hop stays refused after its counter is pruned", async () => {
    const clock = { now: NOW };
    const call = subject(clock, 1);
    const spent = await mintRoot({ maxDepth: 0, maxUses: 1, exp: NOW + 10 });
    const other = await mintRoot({ maxDepth: 0, maxUses: 1, exp: NOW + 20 });

    expect((await call(spent.proof)).code).toBe("ok");
    clock.now = NOW + 10;
    expect((await call(other.proof)).code).toBe("ok");

    clock.now = NOW + 9;
    expect((await call(spent.proof)).code).toBe("expired");
  });
});
