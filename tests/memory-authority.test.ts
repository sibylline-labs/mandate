import { describe, expect, test } from "bun:test";
import { mandateRootRequestOf, rootRequestDigest } from "../packages/core/src/index.js";
import { createMemoryAuthority, createSoftAuthenticator } from "../packages/core/src/testing/index.js";

describe("createMemoryAuthority", () => {
  // admits: integration: tests concurrent first-use interleaving, ancestor-charged budgets, subtree revocation, and request/sign/claim one-time token lifecycle.
  test("enforces single-session lock under concurrent first calls, ancestor-charged uses, subtree revocation, and request/sign/claim", async () => {
    let clock = 1_760_000_000;
    const authority = createMemoryAuthority({ now: () => clock });
    const auth = await createSoftAuthenticator();
    authority.registerPasskey(auth.credentialId, auth.publicKeyJwk);

    // 1. Async request -> pending claim -> sign -> claim -> already_claimed
    const created = await authority.createRequest({
      terms: {
        exp: clock + 1200,
        max_depth: 2,
        max_uses: 2,
        scopes: ["mandate:role:tpm@2?work_ref=github:acme/repo"],
      },
      ttl_seconds: 300,
    });

    const pending = await authority.claimRequest(created.request_id, created.claim_token);
    expect(pending._tag).toBe("pending");

    const view = authority.listRequests().find((r) => r.request_id === created.request_id)!;
    const signer = { _tag: "member" as const, member_id: "mem_01J00000000000000000000001" };
    const rootReq = mandateRootRequestOf(view, signer);
    const assertion = await auth.signChallengeContract(await rootRequestDigest(rootReq));

    const signed = await authority.signRequest(created.request_id, signer, assertion);
    expect(signed._tag).toBe("signed");

    // Concurrent claim race: exactly one succeeds, the other gets already_claimed
    const [claimA, claimB] = await Promise.all([
      authority.claimRequest(created.request_id, created.claim_token),
      authority.claimRequest(created.request_id, created.claim_token),
    ]);
    const minted = claimA._tag === "minted" ? claimA : claimB._tag === "minted" ? claimB : null;
    const other = claimA._tag === "minted" ? claimB : claimA;
    expect(minted?._tag).toBe("minted");
    expect(other).toEqual({ _tag: "request_refused", code: "already_claimed" });
    if (!minted || minted._tag !== "minted") return;

    // 2. Concurrent first calls from two sessions: exactly one binds holder_session, the other gets mandate_out_of_path
    const [uA, uB] = await Promise.all([
      authority.use({ handle: minted.handle, session: "ses_alpha", scope: "mandate:work:admin?work_ref=github:acme/repo/pull/1" }),
      authority.use({ handle: minted.handle, session: "ses_beta", scope: "mandate:work:admin?work_ref=github:acme/repo/pull/1" }),
    ]);
    const winner = uA._tag === "granted" ? "ses_alpha" : uB._tag === "granted" ? "ses_beta" : null;
    const loser = uA._tag === "granted" ? uB : uA;
    expect(winner).not.toBeNull();
    expect(loser).toEqual({ _tag: "refused", code: "mandate_out_of_path" });

    // 3. Mint child from winning session; remaining budget is 1 (root max_uses 2 - 1 spent)
    const widenedChild = await authority.mintChild(
      {
        parent: minted.handle,
        session: winner!,
        child: {
          exp: clock + 600,
          max_depth: 1,
          max_uses: 2, // exceeds remaining 1
          scopes: ["mandate:gate:skip?gate=plan-review&work_ref=github:acme/repo/pull/1"],
          principal: { _tag: "session", session_id: winner! },
        },
      },
      { _tag: "agent" },
    );
    expect(widenedChild).toEqual({ _tag: "refused", code: "widened" });

    const child = await authority.mintChild(
      {
        parent: minted.handle,
        session: winner!,
        child: {
          exp: clock + 600,
          max_depth: 0,
          max_uses: 1,
          scopes: ["mandate:gate:skip?gate=plan-review&work_ref=github:acme/repo/pull/1"],
          principal: { _tag: "session", session_id: winner! },
        },
      },
      { _tag: "agent" },
    );
    expect(child._tag).toBe("minted");
    if (child._tag !== "minted") return;

    // Spend child -> charges child AND root ancestor (root uses_spent becomes 2)
    const childUse = await authority.use({
      handle: child.handle,
      session: "ses_child",
      scope: "mandate:gate:skip?gate=plan-review&work_ref=github:acme/repo/pull/1",
    });
    expect(childUse._tag).toBe("granted");
    expect(authority.node(minted.mandate_id)?.uses_spent).toBe(2);

    // Root is now exhausted
    const exhausted = await authority.use({
      handle: minted.handle,
      session: winner!,
      scope: "mandate:work:admin?work_ref=github:acme/repo/pull/1",
    });
    expect(exhausted).toEqual({ _tag: "refused", code: "exhausted" });

    // 4. Revoking root revokes subtree including child
    const rev = await authority.revoke(minted.mandate_id);
    expect(rev.revoked).toContain(minted.mandate_id);
    expect(rev.revoked).toContain(child.mandate_id);
    expect(authority.node(child.mandate_id)?.revoked).toBe(true);
  });
});
