import { describe, expect, test } from "bun:test";
import {
  AuthorityClientError,
  base64UrlDecode,
  base64UrlEncode,
  createAuthorityClient,
  mandateStampOf,
  rootRequestDigest,
  verifyMandateStamp,
} from "../packages/core/src/index.js";
import { createMemoryAuthority, createSoftAuthenticator } from "../packages/core/src/testing/index.js";

describe("Tier 2 online stamp verifier and Authority HTTP client", () => {
  const NOW = 1_760_000_000;

  // admits: boundary-io: exercises real WebCrypto ES256 JWKS stamp verification and every refusal reason (jwks_unavailable, unknown_key, bad_signature, malformed, stamp_mismatch).
  test("verifyMandateStamp verifies JWKS-backed stamp and refuses unknown_key, bad_signature, org mismatch, and jwks_unavailable", async () => {
    const authority = createMemoryAuthority({ now: () => NOW });
    const auth = await createSoftAuthenticator();
    authority.registerPasskey(auth.credentialId, auth.publicKeyJwk);

    const request = {
      request_id: "01J00000000000000000000010",
      iat: NOW - 5,
      exp: NOW + 600,
      max_depth: 1,
      max_uses: 2,
      scopes: ["mandate:work:admin?work_ref=github:acme/repo"],
      principal: { _tag: "member" as const, member_id: "mem_01J00000000000000000000000" },
    };
    const assertion = await auth.signChallengeContract(await rootRequestDigest(request));
    const minted = await authority.mintRoot({ request, assertion });
    expect(minted._tag).toBe("minted");
    if (minted._tag !== "minted") return;

    const used = await authority.use({
      handle: minted.handle,
      session: "ses_demo",
      scope: "mandate:work:admin?work_ref=github:acme/repo/pull/1",
    });
    expect(used._tag).toBe("granted");
    if (used._tag !== "granted") return;

    const stamp = mandateStampOf(used);
    const jwks = await authority.jwks();

    const ok = await verifyMandateStamp(stamp, jwks, {
      expectedOrgId: authority.orgId,
      expectedIssuer: authority.issuer,
      requireOrgId: true,
      requireIssuer: true,
    });
    expect(ok.verified).toBe(true);

    expect(await verifyMandateStamp(stamp, null)).toEqual({ verified: false, reason: "jwks_unavailable" });
    expect(await verifyMandateStamp(stamp, { keys: [] })).toEqual({ verified: false, reason: "unknown_key" });

    // Wrong org -> stamp_mismatch
    expect(await verifyMandateStamp(stamp, jwks, "org_01J99999999999999999999999")).toEqual({
      verified: false,
      reason: "stamp_mismatch",
    });

    // Mutated signature -> bad_signature (decode -> XOR byte 0 -> re-encode keeps canonical base64url)
    const parts = stamp.attestation.split(".");
    const sigBytes = base64UrlDecode(parts[2]!);
    expect(sigBytes).not.toBeNull();
    const mutatedSig = new Uint8Array(sigBytes!);
    mutatedSig[0] = mutatedSig[0]! ^ 0x01;
    expect(
      await verifyMandateStamp({ ...stamp, attestation: `${parts[0]}.${parts[1]}.${base64UrlEncode(mutatedSig)}` }, jwks),
    ).toEqual({
      verified: false,
      reason: "bad_signature",
    });

    // Non-canonical trailing bits in 86-char P1363 base64url signature -> malformed
    const nonCanonicalSig = `${parts[2]!.slice(0, -1)}B`;
    expect(
      await verifyMandateStamp({ ...stamp, attestation: `${parts[0]}.${parts[1]}.${nonCanonicalSig}` }, jwks),
    ).toEqual({
      verified: false,
      reason: "malformed",
    });
  });

  // admits: boundary-io: exercises real loopback HTTP Bun.serve for createAuthorityClient, HTTPS enforcement, RFC 7807 refusals, and secret redaction.
  test("createAuthorityClient enforces HTTPS by default, speaks /v1/mandates/* over loopback HTTP, and redacts bearers from errors", async () => {
    expect(() => createAuthorityClient({ baseUrl: "http://example.com" })).toThrow(TypeError);

    const authority = createMemoryAuthority({ now: () => NOW });
    const auth = await createSoftAuthenticator();
    authority.registerPasskey(auth.credentialId, auth.publicKeyJwk);

    const request = {
      request_id: "01J00000000000000000000011",
      iat: NOW - 5,
      exp: NOW + 600,
      max_depth: 0,
      max_uses: 1,
      scopes: ["mandate:work:admin?work_ref=github:acme/repo"],
      principal: { _tag: "member" as const, member_id: "mem_01J00000000000000000000000" },
    };
    const assertion = await auth.signChallengeContract(await rootRequestDigest(request));
    const minted = await authority.mintRoot({ request, assertion });
    if (minted._tag !== "minted") throw new Error("mint failed");

    const secretBearer = "tok_secret_value_for_redaction_check";
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      async fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/.well-known/jwks.json") {
          return Response.json(await authority.jwks());
        }
        if (url.pathname === "/v1/mandates/use" && req.method === "POST") {
          const body = (await req.json()) as { handle: string; session: string; scope: string };
          const result = await authority.use(body);
          if (result._tag === "refused") {
            return Response.json({ code: result.code, detail: "refused" }, { status: 403 });
          }
          return Response.json(result);
        }
        if (url.pathname === "/v1/mandates/leaf" && req.method === "POST") {
          // Deliberately echo secret in error detail to prove client redacts it
          const body = (await req.json()) as { handle: string };
          return Response.json(
            { code: "internal_fault", detail: `leaked ${body.handle} and ${secretBearer}` },
            { status: 500 },
          );
        }
        return new Response(null, { status: 404 });
      },
    });

    try {
      const client = createAuthorityClient({
        baseUrl: `http://127.0.0.1:${server.port}`,
        bearerToken: secretBearer,
        allowInsecureHttp: true,
      });

      const jwks = await client.jwks();
      expect(jwks.keys.length).toBe(1);

      const use1 = await client.use({
        handle: minted.handle,
        session: "ses_1",
        scope: "mandate:work:admin?work_ref=github:acme/repo",
      });
      expect(use1._tag).toBe("granted");

      // Second use exceeds max_uses=1 -> refused exhausted
      const use2 = await client.use({
        handle: minted.handle,
        session: "ses_1",
        scope: "mandate:work:admin?work_ref=github:acme/repo",
      });
      expect(use2).toEqual({ _tag: "refused", code: "exhausted" });

      // Server error echoing handle + bearer must be redacted before throwing
      let caught: unknown;
      try {
        await client.readLeaf(minted.handle, "ses_1");
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(AuthorityClientError);
      const msg = (caught as Error).message;
      expect(msg).not.toContain(minted.handle);
      expect(msg).not.toContain(secretBearer);
      expect(msg).toContain("[REDACTED]");
    } finally {
      server.stop(true);
    }
  });
});
