import { beforeAll, describe, expect, test } from "bun:test";
import {
  attenuateOfflineProof,
  exportPublicJwk,
  generateP256KeyPair,
  signHttpRequest,
  verifyHttpRequest,
  verifyOfflineProof,
  type MandateOfflineProof,
  type P256PublicJwk,
  type RootKeyPolicy,
} from "@sibylline-labs/mandate";
import { createSoftAuthenticator, type SoftAuthenticator } from "@sibylline-labs/mandate/testing";
import { createMandateVerifier } from "@sibylline-labs/mandate-executor/core";
import { createMcpMandateMiddleware } from "@sibylline-labs/mandate-mcp";
import { createPaymentMandateGate, PAYMENT_MANDATE_REGISTRY } from "@sibylline-labs/mandate-payments";

const NOW = 1_800_000_000;
const RP = { expectedRpId: "keys.example", expectedOrigin: "https://keys.example" };
const URL_ = "https://api.example/v1/orders";
const HTTP = "mandate:http:request?methods=GET&target=url:api.example/v1/orders";
const SPEND = "mandate:payments:spend?currency=USD&max=500";
const MEMBER = { _tag: "member", member_id: "mem_01J00000000000000000000001" } as const;
const REFUSED = "root_key_not_enrolled";
const registry = PAYMENT_MANDATE_REGISTRY;
const now = () => NOW;

interface Signed {
  readonly proof: MandateOfflineProof;
  readonly holderKey: CryptoKey;
}
/** Present one proof at an entry point and return `"ok"` or the refusal code. */
type Door = (policy: RootKeyPolicy, maxLocalUseEntries?: number) => (signed: Signed) => Promise<string>;

const codeOf = (r: { readonly ok: true } | { readonly ok: false; readonly code: string }): string => (r.ok ? "ok" : r.code);
let jti = 0;
const popRequest = async ({ proof, holderKey }: Signed) => {
  const signed = await signHttpRequest({ method: "GET", url: URL_ }, proof, holderKey, { iat: NOW, jti: `keys-${(jti += 1)}` });
  return new Request(URL_, { headers: signed.headers });
};
const spend = { rail: "crossmint", operation: "order", amountCents: 100, currency: "USD", reserveSpend: true } as const;

const mcpDoor: Door = (policy, maxLocalUseEntries = 100) => {
  const mw = createMcpMandateMiddleware({ scopeMapper: () => HTTP, registry, now, offline: { ...RP, maxLocalUseEntries, ...policy } });
  return async ({ proof }) => codeOf(await mw.verify({ name: "read", arguments: {}, _meta: { mandate: proof } }));
};
const executorDoor: Door = (policy, maxLocalUseEntries = 100) => {
  const verifier = createMandateVerifier({ registry, now, offline: { ...RP, maxLocalUseEntries, ...policy } });
  return async ({ proof }) =>
    codeOf(await verifier.verify({
      toolName: "read",
      requiredScope: HTTP,
      extracted: { present: true, credential: { kind: "offline", proof }, rawSecrets: [] },
    }));
};
const DOORS: ReadonlyArray<readonly [string, Door]> = [
  ["verifyOfflineProof", (policy) => async ({ proof }) => codeOf(await verifyOfflineProof(proof, { ...RP, registry, now: NOW, ...policy }))],
  ["verifyHttpRequest", (policy) => async (signed) =>
    codeOf(await verifyHttpRequest(await popRequest(signed), {
      expectedRpId: RP.expectedRpId, expectedWebAuthnOrigin: RP.expectedOrigin, registry, now: NOW, ...policy,
    }))],
  ["mandate-mcp", mcpDoor],
  ["mandate-executor", executorDoor],
  ["payment gate, offline proof", (policy) => {
    const gate = createPaymentMandateGate({ offline: { ...RP, ...policy }, now });
    return async ({ proof }) => codeOf(await gate.authorize({ ...spend, credential: { kind: "offline", proof } }));
  }],
  ["payment gate, HTTP proof of possession", (policy) => {
    const gate = createPaymentMandateGate({ offline: { ...RP, ...policy }, now, requirePop: true });
    return async (signed) => codeOf(await gate.authorize({ ...spend, credential: { kind: "http_pop", request: await popRequest(signed) } }));
  }],
];

const keyOf = ({ proof }: Signed): P256PublicJwk => proof.root.public_key_jwk;

/** A root good for one use, and a child delegated from it. */
async function mint(authenticator: SoftAuthenticator, requestId: string): Promise<{ readonly root: Signed; readonly child: Signed }> {
  const [agent, sub] = await Promise.all([generateP256KeyPair(), generateP256KeyPair()]);
  const scopes = [HTTP, SPEND];
  const proof = await authenticator.signRootProof({
    request_id: requestId, principal: MEMBER, iat: NOW - 60, exp: NOW + 3600, max_depth: 1, max_uses: 1, scopes,
    cnf: { jwk: await exportPublicJwk(agent.publicKey) },
  });
  const child = await attenuateOfflineProof(
    proof,
    agent.privateKey,
    { scopes, max_depth: 0, max_uses: 1, iat: NOW - 30, cnf: { jwk: await exportPublicJwk(sub.publicKey) } },
    { now: NOW, registry },
  );
  if (!child.ok) throw new Error(`attenuate failed: ${child.code}`);
  return { root: { proof, holderKey: agent.privateKey }, child: { proof: child.proof, holderKey: sub.privateKey } };
}

let holder: Awaited<ReturnType<typeof mint>>;
let stranger: Awaited<ReturnType<typeof mint>>;

beforeAll(async () => {
  const options = { rpId: RP.expectedRpId, origin: RP.expectedOrigin };
  holder = await mint(await createSoftAuthenticator(options), "01J00000000000000000000001");
  stranger = await mint(await createSoftAuthenticator(options), "01J00000000000000000000002");
});

describe.each(DOORS)("enrolled root keys at %s", (_name, door) => {
  // admits: integration: a proof carries its own root key, so only the configured list can tell a stranger's valid signature from the holder's.
  test("grants an enrolled root and its child, and refuses a stranger's root and child", async () => {
    const policy = { enrolledRootKeys: [keyOf(holder.root)] };
    expect(await door(policy)(holder.root)).toBe("ok");
    expect(await door(policy)(holder.child)).toBe("ok");
    expect(await door(policy)(stranger.root)).toBe(REFUSED);
    expect(await door(policy)(stranger.child)).toBe(REFUSED);
  });

  // admits: algorithmic: the options object is optional, so no type makes a caller choose, and an entry point that drops either option would go unnoticed.
  test("refuses every root until keys or the opt-out are configured, and keys win over the opt-out", async () => {
    expect(await door({})(holder.root)).toBe(REFUSED);
    expect(await door({ allowUnenrolledRoot: false })(holder.root)).toBe(REFUSED);
    expect(await door({ allowUnenrolledRoot: true })(stranger.root)).toBe("ok");
    expect(await door({ allowUnenrolledRoot: true, enrolledRootKeys: [keyOf(holder.root)] })(stranger.root)).toBe(REFUSED);
  });
});

describe.each([["mandate-mcp", mcpDoor], ["mandate-executor", executorDoor]] as const)("use counters in %s", (_name, door) => {
  // admits: algorithmic: a refusal after the charge would let strangers fill the bounded counters and lock out enrolled holders.
  test("a refused stranger takes no use counter", async () => {
    const call = door({ enrolledRootKeys: [keyOf(holder.root)] }, 1);
    expect(await call(stranger.root)).toBe(REFUSED);
    expect(await call(holder.root)).toBe("ok");
    expect(await call(holder.root)).toBe("exhausted");
  });
});

describe("root key policy", () => {
  const verify = (proof: MandateOfflineProof, policy: RootKeyPolicy) => verifyOfflineProof(proof, { ...RP, registry, now: NOW, ...policy }).then(codeOf);

  // admits: integration: naming an enrolled key in a stranger's proof must fail the signature check, or the comparison proves nothing.
  test("a stranger cannot claim an enrolled key", async () => {
    const { proof } = stranger.root;
    const claimed = { ...proof, root: { ...proof.root, public_key_jwk: keyOf(holder.root) } };
    expect(await verify(claimed, { enrolledRootKeys: [keyOf(holder.root)] })).toBe("invalid_signature");
  });

  // admits: algorithmic: keys can come from a lookup that fails or knows nobody, and each of those must refuse.
  test("resolves keys per root and refuses when the lookup fails or finds none", async () => {
    const { credentialId } = holder.root.proof.root.webauthn;
    const lookups: Array<unknown> = [];
    const directory: RootKeyPolicy = {
      enrolledRootKeys: async (root) => {
        lookups.push(root);
        return root.credentialId === credentialId ? [keyOf(holder.root)] : [];
      },
    };
    expect(await verify(holder.root.proof, directory)).toBe("ok");
    expect(await verify(stranger.root.proof, directory)).toBe(REFUSED);
    expect(lookups[0]).toEqual({ credentialId, principal: MEMBER });

    const down = () => { throw new Error("directory is down"); };
    for (const none of [down, [], null, "any"]) {
      expect(await verify(holder.root.proof, { enrolledRootKeys: none } as unknown as RootKeyPolicy)).toBe(REFUSED);
    }
  });

  // admits: algorithmic: attenuation opts out by itself because it grants nothing, and that must not switch off keys the caller did give.
  test("attenuation needs no keys but honours them", async () => {
    const attenuate = async (policy: RootKeyPolicy) =>
      codeOf(await attenuateOfflineProof(holder.root.proof, holder.root.holderKey, { scopes: [SPEND], max_depth: 0 }, { now: NOW, registry, ...policy }));
    expect(await attenuate({})).toBe("ok");
    expect(await attenuate({ enrolledRootKeys: [keyOf(holder.root)] })).toBe("ok");
    expect(await attenuate({ enrolledRootKeys: [keyOf(stranger.root)] })).toBe(REFUSED);
  });
});
