import { beforeAll, describe, expect, test } from "bun:test";
import {
  attenuateOfflineProof,
  exportPublicJwk,
  generateP256KeyPair,
  type MandateOfflineProof,
  type P256PublicJwk,
} from "@sibylline-labs/mandate";
import { createSoftAuthenticator, type SoftAuthenticator } from "@sibylline-labs/mandate/testing";
import { createMandateVerifier, type ExecutorOfflineOptions } from "@sibylline-labs/mandate-executor/core";
import { createMcpMandateMiddleware } from "@sibylline-labs/mandate-mcp";

const NOW = 1_800_000_000;
const RP_ID = "keys.example";
const ORIGIN = "https://keys.example";
const SCOPE = "mandate:browser:act?ops=read&origin=docs.example";
const SIGN_URL = "https://signer.example/sign";
const MEMBER = { _tag: "member", member_id: "mem_01J00000000000000000000001" } as const;
const REFUSED = { code: "root_key_not_enrolled", tamper: true, signUrl: null };
const GRANTED = { code: "ok", tamper: false, signUrl: null };

type Keys = ExecutorOfflineOptions["enrolledRootKeys"];
type Outcome = { readonly code: string; readonly tamper: boolean; readonly signUrl: string | null };
type Subject = (enrolledRootKeys: Keys, maxLocalUseEntries?: number) => (proof: MandateOfflineProof) => Promise<Outcome>;

const offlineOptions = (enrolledRootKeys: Keys, maxLocalUseEntries = 100) => ({
  expectedRpId: RP_ID,
  expectedOrigin: ORIGIN,
  maxLocalUseEntries,
  ...(enrolledRootKeys !== undefined ? { enrolledRootKeys } : {}),
});

const SUBJECTS: ReadonlyArray<readonly [string, Subject]> = [
  ["mandate-mcp", (keys, max) => {
    const mw = createMcpMandateMiddleware({ scopeMapper: () => SCOPE, now: () => NOW, offline: offlineOptions(keys, max), signUrl: SIGN_URL });
    return async (proof) => {
      const res = await mw.verify({ name: "read", arguments: {}, _meta: { mandate: proof } });
      return res.ok ? GRANTED : { code: res.code, tamper: res.tamper, signUrl: res.required.sign_url };
    };
  }],
  ["mandate-executor", (keys, max) => {
    const verifier = createMandateVerifier({ now: () => NOW, offline: offlineOptions(keys, max), signUrl: SIGN_URL });
    return async (proof) => {
      const res = await verifier.verify({
        toolName: "read",
        requiredScope: SCOPE,
        extracted: { present: true, credential: { kind: "offline", proof }, rawSecrets: [] },
      });
      return res.ok ? GRANTED : { code: res.code, tamper: res.tamper, signUrl: res.required.sign_url };
    };
  }],
];

const keyOf = (proof: MandateOfflineProof): P256PublicJwk => proof.root.public_key_jwk;

/** A root for one use, and a child delegated from it. */
async function mint(authenticator: SoftAuthenticator, requestId: string): Promise<{ root: MandateOfflineProof; child: MandateOfflineProof }> {
  const agent = await generateP256KeyPair();
  const root = await authenticator.signRootProof({
    request_id: requestId, principal: MEMBER, iat: NOW - 60, exp: NOW + 3600, max_depth: 1, max_uses: 1, scopes: [SCOPE],
    cnf: { jwk: await exportPublicJwk(agent.publicKey) },
  });
  const child = await attenuateOfflineProof(root, agent.privateKey, { scopes: [SCOPE], max_depth: 0, max_uses: 1, iat: NOW - 30 }, { now: NOW });
  if (!child.ok) throw new Error(`attenuate failed: ${child.code}`);
  return { root, child: child.proof };
}

let holder: Awaited<ReturnType<typeof mint>>;
let stranger: Awaited<ReturnType<typeof mint>>;

beforeAll(async () => {
  const options = { rpId: RP_ID, origin: ORIGIN };
  holder = await mint(await createSoftAuthenticator(options), "01J00000000000000000000001");
  stranger = await mint(await createSoftAuthenticator(options), "01J00000000000000000000002");
});

describe.each(SUBJECTS)("enrolled root keys in %s", (_name, subject) => {
  // admits: integration: a proof carries its own root key, so only the configured list can tell a stranger's valid signature from the holder's.
  test("grants an enrolled root and its child, and refuses a stranger's root and child", async () => {
    expect(await subject([keyOf(holder.root)])(holder.root)).toEqual(GRANTED);
    expect(await subject([keyOf(holder.root)])(holder.child)).toEqual(GRANTED);
    expect(await subject([keyOf(holder.root)])(stranger.root)).toEqual(REFUSED);
    expect(await subject([keyOf(holder.root)])(stranger.child)).toEqual(REFUSED);
  });

  // admits: integration: naming an enrolled key in a stranger's proof must fail the signature check, or the comparison proves nothing.
  test("a stranger cannot claim an enrolled key", async () => {
    const claimed = { ...stranger.root, root: { ...stranger.root.root, public_key_jwk: keyOf(holder.root) } };
    expect((await subject([keyOf(holder.root)])(claimed)).code).toBe("invalid_signature");
  });

  // admits: algorithmic: a refusal after the charge would let strangers fill the bounded counters and lock out enrolled holders.
  test("a refused stranger takes no use counter", async () => {
    const call = subject([keyOf(holder.root)], 1);
    expect(await call(stranger.root)).toEqual(REFUSED);
    expect(await call(holder.root)).toEqual(GRANTED);
    expect((await call(holder.root)).code).toBe("exhausted");
  });

  // admits: algorithmic: keys can come from a lookup that fails or knows nobody, and each of those must refuse.
  test("resolves keys per root and refuses when the lookup fails or finds none", async () => {
    const lookups: Array<unknown> = [];
    const directory = subject(async (root) => {
      lookups.push(root);
      return root.credentialId === holder.root.root.webauthn.credentialId ? [keyOf(holder.root)] : [];
    });
    expect(await directory(holder.root)).toEqual(GRANTED);
    expect(await directory(stranger.root)).toEqual(REFUSED);
    expect(lookups[0]).toEqual({ credentialId: holder.root.root.webauthn.credentialId, principal: MEMBER });

    const broken = subject(() => { throw new Error("directory is down"); });
    expect(await broken(holder.root)).toEqual(REFUSED);
    for (const none of [[], null, "any"]) expect(await subject(none as unknown as Keys)(holder.root)).toEqual(REFUSED);
  });

  // admits: integration: leaving the option out keeps accepting any passkey, which the threat model documents as the unset behaviour.
  test("accepts any valid root when no keys are configured", async () => {
    expect(await subject(undefined)(stranger.root)).toEqual(GRANTED);
  });
});
