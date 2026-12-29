/**
 * In-memory reference Tier 2 Mandate Authority (`createMemoryAuthority`).
 *
 * Pure WebCrypto, single-tenant, enforcing real `narrows()` containment,
 * synchronous post-await holder-session binding, ancestor-charged `max_uses`,
 * subtree revocation, JWKS attestation signing, async request/sign/claim, spend holds,
 * and sign/revoke wake events.
 */

import * as c from "../core/index.js";
import type {
  MandateNarrowsCtx,
  MandateNodeClaims,
  MandateRefusalCode,
  MandateUseAttestationPayload,
  MandateWakeRecord,
  P256PublicJwk,
  WebAuthnAssertion,
} from "../core/index.js";
import { createMemoryRequestHandlers } from "./memory-requests.js";
import { createMemorySpendDoors } from "./memory-spend.js";
import type {
  MemoryAuthority,
  MemoryAuthorityNode,
  MemoryAuthorityOptions,
  StoredNode,
  StoredRequest,
} from "./memory-types.js";

export type { MemoryAuthority, MemoryAuthorityNode, MemoryAuthorityOptions };

const DEFAULT_ORG_ULID = "01J00000000000000000000000";
const KID = "mandate-memory-1";
const refused = (code: MandateRefusalCode) => ({ _tag: "refused", code }) as const;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

function parseClientDataChallenge(assertion: WebAuthnAssertion): { type?: unknown; challenge?: unknown } | null {
  const bytes = c.base64UrlDecode(assertion.client_data_json);
  const text = bytes === null ? null : c.utf8Decode(bytes);
  if (text === null) return null;
  try {
    const parsed: unknown = JSON.parse(text);
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** Create a pure WebCrypto in-memory Tier 2 Mandate Authority. */
export function createMemoryAuthority(options: MemoryAuthorityOptions = {}): MemoryAuthority {
  const orgUlid = (options.orgId ?? DEFAULT_ORG_ULID).replace(/^org_/, "");
  if (!c.isUlid(orgUlid)) throw new TypeError("createMemoryAuthority: orgId must be a valid ULID");
  const issuer = options.issuer ?? "https://authority.mandate.test";
  if (!c.isMandateIssuer(issuer)) throw new TypeError("createMemoryAuthority: issuer must be an https:// origin");
  const signUrlBase = (options.signUrlBase ?? `${issuer}/mandates/requests`).replace(/\/+$/, "");
  if (options.onEvent !== undefined && !c.isMandateSignUrl(signUrlBase)) {
    throw new TypeError("createMemoryAuthority: onEvent needs an https:// signUrlBase");
  }

  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const newId = c.createUlidFactory(() => now() * 1000);
  const narrowsCtx: MandateNarrowsCtx = {
    registry: options.registry ?? c.MANDATE_REGISTRY,
    refContains: options.refContains ?? options.workRefContains,
  };

  const passkeys = new Map<string, P256PublicJwk>();
  const nodes = new Map<string, StoredNode>();
  const byHash = new Map<string, string>();
  const requests = new Map<string, StoredRequest>();

  let keyPromise: Promise<CryptoKeyPair> | null = null;
  const signingKey = () => (keyPromise ??= c.generateP256KeyPair());

  const isRevoked = (id: string): boolean => {
    for (let n = nodes.get(id); n !== undefined; n = n.claims.parent ? nodes.get(n.claims.parent.id) : undefined) {
      if (n.revoked) return true;
    }
    return false;
  };

  const lineOf = (leaf: StoredNode): Array<StoredNode> => {
    const out: Array<StoredNode> = [];
    for (let n: StoredNode | undefined = leaf; n !== undefined; n = n.claims.parent ? nodes.get(n.claims.parent.id) : undefined) {
      out.unshift(n);
    }
    return out;
  };

  const remainingOn = (line: ReadonlyArray<StoredNode>): number =>
    c.mandateRemainingUses(line.map((n) => ({ max_uses: n.claims.max_uses, uses_spent: n.usesSpent })));

  const ledger = c.createSpendLedger({ store: options.spendStore ?? c.createMemorySpendStore(), now, newId });

  /** Runs after the state change has committed, so nothing here may throw into the caller. */
  const emit = (build: () => MandateWakeRecord): void => {
    if (options.onEvent === undefined) return;
    try {
      void Promise.resolve(options.onEvent(build())).catch(() => undefined);
    } catch {
      // A lost wake event is recovered by polling; a lost signature or revocation is not.
    }
  };

  const nodeOf = (handleHash: string | null, session: string): StoredNode | MandateRefusalCode => {
    const id = handleHash === null ? undefined : byHash.get(handleHash);
    const node = id === undefined ? undefined : nodes.get(id);
    if (node === undefined) return "unknown_mandate";
    return node.holder !== null && node.holder !== session ? "mandate_out_of_path" : node;
  };

  const admit = (handleHash: string | null, session: string, at: number): StoredNode | MandateRefusalCode => {
    const node = nodeOf(handleHash, session);
    if (typeof node === "string") return node;
    if (isRevoked(node.claims.id)) return "revoked";
    if (at >= node.claims.exp) return "expired";
    return node;
  };

  const present = async (handle: unknown): Promise<string | null> => {
    const presented = await c.presentMandateHandle(handle);
    return presented !== null && presented.claimedOrgId === orgUlid ? presented.handleHash : null;
  };

  const verifyPasskey = async (assertion: WebAuthnAssertion, challenge: string): Promise<boolean> => {
    if (options.verifyAssertion !== undefined) {
      const client = parseClientDataChallenge(assertion);
      if (client?.type !== "webauthn.get" || client.challenge !== challenge) return false;
      return options.verifyAssertion(assertion, challenge);
    }
    if (passkeys.size > 0) {
      const jwk = passkeys.get(assertion.credential_id);
      if (jwk === undefined) return false;
      const res = await c.verifyWebAuthnAssertion(
        { authenticatorData: assertion.authenticator_data, clientDataJSON: assertion.client_data_json, signature: assertion.signature },
        jwk,
        {
          expectedChallenge: challenge,
          ...(options.rpId !== undefined ? { expectedRpId: options.rpId } : {}),
          ...(options.origin !== undefined ? { expectedOrigin: options.origin } : {}),
        },
      );
      return res.ok;
    }
    const client = parseClientDataChallenge(assertion);
    return client?.type === "webauthn.get" && client.challenge === challenge;
  };

  const hasInvalidScopeOrDirectRootViolation = (scopes: ReadonlyArray<string>, maxDepth: number, isChild: boolean): boolean => {
    const registry = narrowsCtx.registry ?? c.MANDATE_REGISTRY;
    for (const s of scopes) {
      const decoded = c.decodeRegisteredScope(s, registry);
      if (decoded === null || (decoded.entry.direct_root_only && (maxDepth !== 0 || isChild))) return true;
    }
    return false;
  };

  const signAttestation = async (payload: MandateUseAttestationPayload): Promise<string> =>
    c.signCompactEs256Jws(payload as unknown as Record<string, unknown>, (await signingKey()).privateKey, {
      typ: "mandate-use+jws",
      kid: KID,
    });

  const requestHandlers = createMemoryRequestHandlers({
    orgUlid, signUrlBase, now, newId, nodes, byHash, requests, isRevoked, verifyPasskey, hasInvalidScopeOrDirectRootViolation, emit,
  });
  const spendDoors = createMemorySpendDoors({ ledger, narrowsCtx, now, present, nodeOf, admit, lineOf, remainingOn });

  return {
    orgId: `org_${orgUlid}`,
    issuer,
    registerPasskey: (credentialId, publicKeyJwk) => { passkeys.set(credentialId, publicKeyJwk); },
    mintRoot: async (input) => {
      if (!isRecord(input) || !isRecord(input.request)) return refused("agent_root");
      const req = input.request;
      if (!isRecord(req.principal) || req.principal._tag !== "member") return refused("agent_root");
      if (!c.isMandateRootRequest(req)) throw new TypeError("mintRoot: invalid MandateMintRootRequest");
      if (input.assertion === null || !c.isWebAuthnAssertion(input.assertion)) return refused("agent_root");
      if (hasInvalidScopeOrDirectRootViolation(req.scopes, req.max_depth, false)) return refused("widened");

      const challenge = await c.rootRequestDigest(req);
      if (!(await verifyPasskey(input.assertion, challenge))) return refused("agent_root");

      const at = now();
      if (at >= req.exp) return refused("expired");
      const id = newId();
      const { request_id: _r, iat: _i, ...terms } = req;
      const claims: Omit<MandateNodeClaims, "holder_session"> = { ...terms, id, parent: null, root_id: id, iat: at };
      const digest = await c.mandateNodeDigest({ ...claims, holder_session: null });
      const handle = c.formatMandateHandle(orgUlid, c.generateMandateHandleSecret());
      const presented = await c.presentMandateHandle(handle);
      nodes.set(id, { claims, digest, holder: null, usesSpent: 0, revoked: false, children: [] });
      byHash.set(presented!.handleHash, id);
      return { _tag: "minted", mandate_id: id, handle, digest, claims: { ...claims, holder_session: null } };
    },
    mintChild: async ({ parent, session, child }, caller) => {
      if (!c.isMandateSessionId(session) || !c.isMandateChildTerms(child)) return refused("widened");
      const handleHash = await present(parent);
      const handle = c.formatMandateHandle(orgUlid, c.generateMandateHandleSecret());
      const childPresented = await c.presentMandateHandle(handle);
      const id = newId();
      const at = now();

      const admitted = admit(handleHash, session, at);
      if (typeof admitted === "string") return refused(admitted);
      const principal = c.pinChildPrincipal(caller, session, child.principal);
      if (principal === null) return refused("widened");
      const remaining = remainingOn(lineOf(admitted));
      if (remaining === 0) return refused("exhausted");

      const p = admitted.claims;
      const widened =
        p.max_depth === 0 ||
        child.max_depth >= p.max_depth ||
        child.exp > p.exp ||
        child.max_uses > remaining ||
        hasInvalidScopeOrDirectRootViolation(child.scopes, child.max_depth, true) ||
        !c.narrowsAll(p.scopes, child.scopes, narrowsCtx);
      if (widened) return refused("widened");
      if (at >= child.exp) return refused("expired");

      const claims: Omit<MandateNodeClaims, "holder_session"> = {
        ...child, principal, id, parent: { id: p.id, digest: admitted.digest }, root_id: p.root_id, iat: at,
      };
      admitted.holder = session;
      const digest = await c.mandateNodeDigest({ ...claims, holder_session: null });
      nodes.set(id, { claims, digest, holder: null, usesSpent: 0, revoked: false, children: [] });
      byHash.set(childPresented!.handleHash, id);
      admitted.children.push(id);
      return { _tag: "minted", mandate_id: id, handle, digest, claims: { ...claims, holder_session: null } };
    },
    use: async ({ handle, session, scope }) => {
      const handleHash = await present(handle);
      await signingKey();
      const at = now();
      const useId = newId();

      const admitted = admit(handleHash, session, at);
      if (typeof admitted === "string") return refused(admitted);
      const covered = c.coveringScope(admitted.claims.scopes, scope, narrowsCtx);
      if (covered === null) return refused("not_covered");
      const line = lineOf(admitted);
      if (remainingOn(line) === 0) return refused("exhausted");

      admitted.holder = session;
      for (const n of line) n.usesSpent += 1;

      const chain_digest = await c.mandateChainDigest(line.map((n) => n.digest));
      const fixed = { use_id: useId, mandate_id: admitted.claims.id, root_id: admitted.claims.root_id, scope: covered, chain_digest };
      const attestation = await signAttestation({ ...fixed, iat: at, iss: issuer, org_id: `org_${orgUlid}` });
      return { _tag: "granted", id: fixed.mandate_id, use_id: useId, root_id: fixed.root_id, scope: covered, chain_digest, attestation, used_at: at };
    },
    revoke: async (mandateId) => {
      const ended: Array<string> = [];
      const queue = [mandateId];
      for (let id = queue.shift(); id !== undefined; id = queue.shift()) {
        const n = nodes.get(id);
        if (n === undefined) continue;
        if (!n.revoked) ended.push(id);
        queue.push(...n.children);
      }
      // First, because it can throw: a failed revoke must leave the nodes open to a retry.
      ledger.revoke(ended);
      for (const id of ended) nodes.get(id)!.revoked = true;
      const at = now();
      for (const id of ended) {
        emit(() =>
          c.mandateNodeRevokedEvent({
            org_id: orgUlid, mandate_id: id, root_id: nodes.get(id)!.claims.root_id,
            actor: "authority", actor_trust: "ours", url: `${issuer}/mandates/${id}`, at,
          }),
        );
      }
      return { revoked: ended };
    },
    ...requestHandlers,
    ...spendDoors,
    spend: ledger,
    node: (mandateId) => {
      const n = nodes.get(mandateId);
      return n === undefined
        ? undefined
        : { claims: { ...n.claims, holder_session: n.holder }, digest: n.digest, uses_spent: n.usesSpent, revoked: isRevoked(mandateId) };
    },
    jwks: async () => ({
      keys: [await c.exportPublicJwk((await signingKey()).publicKey, { kid: KID, alg: "ES256", use: "sig" })],
    }),
  };
}

export const makeMandateFake = createMemoryAuthority;
