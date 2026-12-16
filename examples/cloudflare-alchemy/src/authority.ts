/**
 * The authority's single Durable Object. It owns every node, use and revocation.
 *
 * Each operation runs its checks once before the crypto awaits, as a fast refusal, and again
 * inside `transactionSync` with the writes. Only the second run decides, so no await sits
 * between a check and the write it guards.
 */

import { DurableObject } from "cloudflare:workers";
import {
  coveringScope,
  decodeRegisteredScope,
  formatMandateHandle,
  generateMandateHandleSecret,
  generateUlid,
  importP256SignKey,
  isMandateIssuer,
  mandateChainDigest,
  mandateNodeDigest,
  mandateRemainingUses,
  MANDATE_REGISTRY,
  narrowsAll,
  pinChildPrincipal,
  presentMandateHandle,
  signCompactEs256Jws,
  type MandateMintChildRequest,
  type MandateMintResult,
  type MandateNodeClaims,
  type MandateRefusalCode,
  type MandateRootRequest,
  type MandateUseResult,
} from "@sibylline-labs/mandate";
import type { AuthorityConfig } from "./config.ts";
import { LINE, REVOKE, SCHEMA, type NodeRow, type UseRow } from "./schema.ts";

/** Scopes this authority will mint and spend. Swap in your own registry here. */
export const REGISTRY = MANDATE_REGISTRY;

type Claims = Omit<MandateNodeClaims, "holder_session">;
type Refusal = { readonly _tag: "refused"; readonly code: MandateRefusalCode };
type Line = ReadonlyArray<NodeRow>;
export type RootResult = MandateMintResult | { readonly _tag: "request_replayed"; readonly mandate_id: string };
export type UseResult = MandateUseResult | { readonly _tag: "idempotency_conflict" };

export interface UseInput {
  readonly handle: string;
  readonly session: string;
  readonly scope: string;
  readonly idempotency_key: string | null;
}

const refused = (code: MandateRefusalCode): Refusal => ({ _tag: "refused", code });
const isRefusal = (v: unknown): v is Refusal => (v as Refusal)?._tag === "refused";
const now = () => Math.floor(Date.now() / 1000);
const claimsOf = (row: NodeRow): Claims => JSON.parse(row.claims) as Claims;

function invalidScopes(scopes: ReadonlyArray<string>, maxDepth: number, isChild: boolean): boolean {
  return scopes.some((s) => {
    const decoded = decodeRegisteredScope(s, REGISTRY);
    return decoded === null || (decoded.entry.direct_root_only && (maxDepth !== 0 || isChild));
  });
}

export class MandateAuthority extends DurableObject {
  #ready = false;

  /** Creates the tables on first use, never in the constructor. */
  #sql(): SqlStorage {
    if (!this.#ready) {
      this.ctx.storage.sql.exec(SCHEMA);
      this.#ready = true;
    }
    return this.ctx.storage.sql;
  }

  #line(id: string): Line {
    return this.#sql().exec<NodeRow>(LINE, id).toArray();
  }

  /** The presented node's line (leaf first), or the refusal the memory authority gives. */
  #admit(handleHash: string | null, session: string, at: number): Line | Refusal {
    const leaf = handleHash === null ? undefined : this.#sql().exec<NodeRow>("SELECT * FROM nodes WHERE handle_hash = ?", handleHash).toArray()[0];
    if (leaf === undefined) return refused("unknown_mandate");
    if (leaf.holder !== null && leaf.holder !== session) return refused("mandate_out_of_path");
    const line = this.#line(leaf.id);
    if (line.some((n) => n.revoked_at !== null)) return refused("revoked");
    if (at >= claimsOf(leaf).exp) return refused("expired");
    return line;
  }

  #remaining(line: Line): number {
    return mandateRemainingUses(line.map((n) => ({ max_uses: n.max_uses, uses_spent: n.uses_spent })));
  }

  async #handle(config: AuthorityConfig, presented?: string) {
    const parent = presented === undefined ? null : await presentMandateHandle(presented);
    const parentHash = parent !== null && parent.claimedOrgId === config.orgUlid ? parent.handleHash : null;
    const handle = formatMandateHandle(config.orgUlid, generateMandateHandleSecret());
    return { parentHash, handle, handleHash: (await presentMandateHandle(handle))!.handleHash };
  }

  #insert(claims: Claims, digest: string, chainDigest: string, handleHash: string, requestId: string | null): void {
    this.#sql().exec(
      "INSERT INTO nodes (id, parent_id, request_id, handle_hash, claims, digest, chain_digest, max_uses) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      claims.id, claims.parent?.id ?? null, requestId, handleHash, JSON.stringify(claims), digest, chainDigest, claims.max_uses,
    );
  }

  /** Mint a root on the operator's authority. `request_id` mints at most once. */
  async mintRoot(config: AuthorityConfig, request: MandateRootRequest): Promise<RootResult> {
    if (invalidScopes(request.scopes, request.max_depth, false)) return refused("widened");
    if (now() >= request.exp) return refused("expired");
    const { handle, handleHash } = await this.#handle(config);
    const id = generateUlid();
    const { request_id: requestId, iat: _iat, ...terms } = request;
    const claims: Claims = { ...terms, id, parent: null, root_id: id, iat: now() };
    const digest = await mandateNodeDigest({ ...claims, holder_session: null });
    const chainDigest = await mandateChainDigest([digest]);
    return this.ctx.storage.transactionSync(() => {
      const prior = this.#sql().exec<{ id: string }>("SELECT id FROM nodes WHERE request_id = ?", requestId).toArray()[0];
      if (prior !== undefined) return { _tag: "request_replayed", mandate_id: prior.id } as const;
      this.#insert(claims, digest, chainDigest, handleHash, requestId);
      return { _tag: "minted", mandate_id: id, handle, digest, claims: { ...claims, holder_session: null } } as const;
    });
  }

  /** Attenuate: the child must be strictly narrower than its parent on every axis. */
  async mintChild(config: AuthorityConfig, { parent, session, child }: MandateMintChildRequest): Promise<MandateMintResult> {
    const { parentHash, handle, handleHash } = await this.#handle(config, parent);
    const principal = pinChildPrincipal({ _tag: "agent" }, session, child.principal);
    const check = (at: number): Line | Refusal => {
      const line = this.#admit(parentHash, session, at);
      if (isRefusal(line)) return line;
      if (principal === null) return refused("widened");
      const remaining = this.#remaining(line);
      if (remaining === 0) return refused("exhausted");
      const p = claimsOf(line[0]!);
      const widened =
        p.max_depth === 0 ||
        child.max_depth >= p.max_depth ||
        child.exp > p.exp ||
        child.max_uses > remaining ||
        invalidScopes(child.scopes, child.max_depth, true) ||
        !narrowsAll(p.scopes, child.scopes, { registry: REGISTRY });
      if (widened) return refused("widened");
      return at >= child.exp ? refused("expired") : line;
    };
    const first = check(now());
    if (isRefusal(first)) return first;

    const p = first[0]!;
    const id = generateUlid();
    const claims: Claims = { ...child, principal: principal!, id, parent: { id: p.id, digest: p.digest }, root_id: claimsOf(p).root_id, iat: now() };
    const digest = await mandateNodeDigest({ ...claims, holder_session: null });
    const chainDigest = await mandateChainDigest([...first.map((n) => n.digest).reverse(), digest]);
    return this.ctx.storage.transactionSync(() => {
      const line = check(now());
      if (isRefusal(line)) return line;
      this.#sql().exec("UPDATE nodes SET holder = ? WHERE id = ?", session, p.id);
      this.#insert(claims, digest, chainDigest, handleHash, null);
      return { _tag: "minted", mandate_id: id, handle, digest, claims: { ...claims, holder_session: null } } as const;
    });
  }

  /**
   * Spend one use, charged to the node and every ancestor in one transaction. A repeated
   * `idempotency_key` returns the first use and spends nothing; reused for another scope, it conflicts.
   */
  async use(config: AuthorityConfig, issuer: string, input: UseInput): Promise<UseResult> {
    const key = await importP256SignKey(config.signingJwk);
    if (key === null) throw new TypeError("signing key does not import");
    const { parentHash } = await this.#handle(config, input.handle);
    const useId = generateUlid();
    const outcome = this.ctx.storage.transactionSync((): { row: UseRow; line: Line } | Refusal | { _tag: "idempotency_conflict" } => {
      const at = now();
      const line = this.#admit(parentHash, input.session, at);
      if (isRefusal(line)) return line;
      const leaf = line[0]!;
      if (input.idempotency_key !== null) {
        const prior = this.#sql().exec<UseRow>("SELECT * FROM uses WHERE mandate_id = ? AND idempotency_key = ?", leaf.id, input.idempotency_key).toArray()[0];
        if (prior !== undefined) return prior.requested === input.scope ? { row: prior, line } : { _tag: "idempotency_conflict" };
      }
      const scope = coveringScope(claimsOf(leaf).scopes, input.scope, { registry: REGISTRY });
      if (scope === null) return refused("not_covered");
      if (this.#remaining(line) === 0) return refused("exhausted");
      for (const n of line) this.#sql().exec("UPDATE nodes SET uses_spent = uses_spent + 1 WHERE id = ?", n.id);
      this.#sql().exec("UPDATE nodes SET holder = ? WHERE id = ?", input.session, leaf.id);
      const row: UseRow = { use_id: useId, mandate_id: leaf.id, requested: input.scope, scope, used_at: at };
      this.#sql().exec(
        "INSERT INTO uses (use_id, mandate_id, idempotency_key, requested, scope, used_at) VALUES (?, ?, ?, ?, ?, ?)",
        row.use_id, row.mandate_id, input.idempotency_key, row.requested, row.scope, row.used_at,
      );
      return { row, line };
    });
    if ("_tag" in outcome) return outcome;

    // The stamp is derived from the stored row, so a replay re-signs the same payload.
    const { row, line } = outcome;
    const leaf = line[0]!;
    const fixed = { use_id: row.use_id, mandate_id: row.mandate_id, root_id: claimsOf(leaf).root_id, scope: row.scope, chain_digest: leaf.chain_digest };
    const attestation = await signCompactEs256Jws(
      { ...fixed, iat: row.used_at, org_id: `org_${config.orgUlid}`, ...(isMandateIssuer(issuer) ? { iss: issuer } : {}) },
      key,
      { typ: "mandate-use+jws", kid: config.kid },
    );
    const { mandate_id: id, ...stamp } = fixed;
    return { _tag: "granted", id, ...stamp, attestation, used_at: row.used_at };
  }

  /** Revoke a node and its whole subtree. Unknown ids return null; repeats return []. */
  revoke(mandateId: string): { readonly revoked: ReadonlyArray<string> } | null {
    return this.ctx.storage.transactionSync(() => {
      if (this.#sql().exec("SELECT 1 FROM nodes WHERE id = ?", mandateId).toArray().length === 0) return null;
      return { revoked: this.#sql().exec<{ id: string }>(REVOKE, mandateId, now()).toArray().map((r) => r.id) };
    });
  }

  /** Operator view of one node and its uses. */
  read(mandateId: string) {
    const node = this.#sql().exec<NodeRow>("SELECT * FROM nodes WHERE id = ?", mandateId).toArray()[0];
    if (node === undefined) return null;
    const uses = this.#sql().exec<UseRow>("SELECT * FROM uses WHERE mandate_id = ? ORDER BY used_at, use_id", mandateId).toArray();
    return {
      claims: { ...claimsOf(node), holder_session: node.holder },
      digest: node.digest,
      jws: null,
      revoked: this.#line(mandateId).some((n) => n.revoked_at !== null),
      uses_spent: node.uses_spent,
      uses: uses.map((u) => ({ use_id: u.use_id, mandate_id: u.mandate_id, scope: u.scope, used_at: new Date(u.used_at * 1000).toISOString(), widened_by: [] })),
    };
  }
}
