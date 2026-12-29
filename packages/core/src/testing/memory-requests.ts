/**
 * Async `request -> sign -> claim` lifecycle operations for `createMemoryAuthority()`.
 */

import {
  formatMandateHandle,
  generateMandateClaimToken,
  generateMandateHandleSecret,
  hashMandateClaimToken,
  isMandateRequestTerms,
  MANDATE_REQUEST_TTL_DEFAULT,
  MANDATE_REQUEST_TTL_MAX,
  MANDATE_REQUEST_TTL_MIN,
  mandateNodeDigest,
  mandateRequestSignedEvent,
  mandateRequestStatusAt,
  mandateRootRequestOf,
  presentMandateHandle,
  rootRequestDigest,
  type MandateClaimResult,
  type MandateMemberPrincipal,
  type MandateNodeClaims,
  type MandateRefusalCode,
  type MandateRequestCreate,
  type MandateRequestCreated,
  type MandateRequestRefusalCode,
  type MandateRequestSignResult,
  type MandateRequestView,
  type WebAuthnAssertion,
} from "../core/index.js";
import type { MemoryStoreCtx } from "./memory-types.js";

const refused = (code: MandateRefusalCode) => ({ _tag: "refused", code }) as const;
const reqRefused = (code: MandateRequestRefusalCode) => ({ _tag: "request_refused", code }) as const;

export function createMemoryRequestHandlers(ctx: MemoryStoreCtx) {
  return {
    createRequest: async (input: MandateRequestCreate): Promise<MandateRequestCreated> => {
      if (!isMandateRequestTerms(input.terms)) {
        throw new TypeError("createRequest: invalid MandateRequestTerms");
      }
      const ttl = input.ttl_seconds ?? MANDATE_REQUEST_TTL_DEFAULT;
      if (!Number.isInteger(ttl) || ttl < MANDATE_REQUEST_TTL_MIN || ttl > MANDATE_REQUEST_TTL_MAX) {
        throw new TypeError("createRequest: ttl_seconds out of bounds");
      }
      const claimToken = generateMandateClaimToken();
      const claimTokenHash = (await hashMandateClaimToken(claimToken))!;
      const at = ctx.now();
      const requestId = ctx.newId();
      const expiresAt = at + ttl;
      ctx.requests.set(requestId, {
        request_id: requestId,
        claimTokenHash,
        terms: input.terms,
        iat: at,
        expires_at: expiresAt,
        status: "pending",
        mandateId: null,
      });
      return { request_id: requestId, sign_url: `${ctx.signUrlBase}/${requestId}`, claim_token: claimToken, expires_at: expiresAt };
    },

    listRequests: (): ReadonlyArray<MandateRequestView> => {
      const at = ctx.now();
      return [...ctx.requests.values()].map((r) => ({
        request_id: r.request_id,
        status: mandateRequestStatusAt(r, at),
        terms: r.terms,
        iat: r.iat,
        expires_at: r.expires_at,
        mandate_id: r.mandateId,
      }));
    },

    signRequest: async (
      requestId: string,
      signer: MandateMemberPrincipal,
      assertion: WebAuthnAssertion,
    ): Promise<MandateRequestSignResult> => {
      const row = ctx.requests.get(requestId);
      if (row === undefined) return reqRefused("unknown_request");
      const status = mandateRequestStatusAt(row, ctx.now());
      if (status === "expired") return reqRefused("request_expired");
      if (status === "signed") return reqRefused("already_signed");
      if (status === "claimed") return reqRefused("already_claimed");

      const rootReq = mandateRootRequestOf(row, signer);
      if (ctx.hasInvalidScopeOrDirectRootViolation(rootReq.scopes, rootReq.max_depth, false)) return refused("widened");

      const challenge = await rootRequestDigest(rootReq);
      if (!(await ctx.verifyPasskey(assertion, challenge))) return refused("agent_root");

      const at = ctx.now();
      const id = ctx.newId();
      const claims: Omit<MandateNodeClaims, "holder_session"> = {
        id,
        parent: null,
        root_id: id,
        iat: at,
        exp: rootReq.exp,
        max_depth: rootReq.max_depth,
        max_uses: rootReq.max_uses,
        scopes: rootReq.scopes,
        principal: signer,
      };
      const digest = await mandateNodeDigest({ ...claims, holder_session: null });

      // Re-check mutable status synchronously after all awaits.
      const statusNow = mandateRequestStatusAt(row, ctx.now());
      if (statusNow === "expired") return reqRefused("request_expired");
      if (statusNow === "signed") return reqRefused("already_signed");
      if (statusNow === "claimed") return reqRefused("already_claimed");
      if (ctx.now() >= rootReq.exp) return refused("expired");

      ctx.nodes.set(id, { claims, digest, holder: null, usesSpent: 0, revoked: false, children: [] });
      row.status = "signed";
      row.mandateId = id;
      ctx.emit(() =>
        mandateRequestSignedEvent({
          org_id: ctx.orgUlid, request_id: requestId, mandate_id: id,
          actor: signer.member_id, actor_trust: "operator", url: `${ctx.signUrlBase}/${requestId}`, at,
        }),
      );
      return { _tag: "signed", request_id: requestId, mandate_id: id, digest };
    },

    claimRequest: async (requestId: string, claimToken: string): Promise<MandateClaimResult> => {
      const tokenHash = await hashMandateClaimToken(claimToken);
      const handle = formatMandateHandle(ctx.orgUlid, generateMandateHandleSecret());
      const presented = await presentMandateHandle(handle);

      // Synchronous read + check + state transition after all awaits.
      const row = ctx.requests.get(requestId);
      if (tokenHash === null || row === undefined || row.claimTokenHash !== tokenHash) return reqRefused("unknown_request");
      const at = ctx.now();
      const status = mandateRequestStatusAt(row, at);
      if (status === "expired") return reqRefused("request_expired");
      if (status === "claimed") return reqRefused("already_claimed");
      if (status === "pending") return { _tag: "pending", request_id: requestId, expires_at: row.expires_at };

      const node = row.mandateId ? ctx.nodes.get(row.mandateId) : undefined;
      if (node === undefined) return refused("unknown_mandate");
      if (ctx.isRevoked(node.claims.id)) return refused("revoked");
      if (at >= node.claims.exp) return refused("expired");

      row.status = "claimed";
      ctx.byHash.set(presented!.handleHash, node.claims.id);
      return {
        _tag: "minted",
        mandate_id: node.claims.id,
        handle,
        digest: node.digest,
        claims: { ...node.claims, holder_session: node.holder },
      };
    },
  };
}
