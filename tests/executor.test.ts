import { beforeAll, describe, expect, test } from "bun:test";
import {
  defineApp,
  dynamicRouter,
  mutation,
  number,
  object,
  query,
  router,
  string,
} from "apps";
import {
  attenuateOfflineProof,
  exportPublicJwk,
  generateP256KeyPair,
  MANDATE_OFFLINE_PROOF_VERSION,
  MANDATE_REGISTRY,
  rootRequestDigest,
  type MandateOfflineProof,
  type MandateRegistry,
  type MandateRootRequest,
} from "@sibylline-labs/mandate";
import { createMemoryAuthority, createSoftAuthenticator, type SoftAuthenticator } from "@sibylline-labs/mandate/testing";
import {
  createMandateApproval,
  createMandateVerifier,
  guardMandateHandler,
  stripCredentialFromInput,
  withMandateApproval,
  withMandateApprovals,
  type MandateApprovalDecisionEvent,
  type MandateRequiredPayload,
} from "@sibylline-labs/mandate-executor";

const NOW = 1_800_000_000;
const RP_ID = "executor.example.com";
const ORIGIN = "https://executor.example.com";

const DEMO_REGISTRY: MandateRegistry = {
  ...MANDATE_REGISTRY,
  "refund:issue": {
    params: {
      amount_cents: { type: "int", required: true, min: 0, max: 1_000_000 },
      currencies: { type: "set", required: true, values: ["EUR", "GBP", "USD"] },
    },
    role_eligible: false,
    enforcement_locus: "server",
    move_grace: null,
    internal: false,
    defaults: {},
    template: "Issue refund up to {amount_cents} cents in {currencies}",
  },
  "github:merge": {
    params: {
      repo: { type: "ref", required: true },
      branch: { type: "enum", required: false },
    },
    role_eligible: false,
    enforcement_locus: "server",
    move_grace: null,
    internal: false,
    defaults: {},
    template: "Merge pull request in {repo}",
  },
};

function mapTool({ toolName, toolInput }: { readonly toolName: string; readonly toolInput: unknown }): string | null {
  const input = (toolInput ?? {}) as Record<string, unknown>;
  if (toolName === "refunds.issue" || toolName === "issueRefund") {
    return `mandate:refund:issue?amount_cents=${Number(input.amountCents)}&currencies=${String(input.currency ?? "USD")}`;
  }
  if (toolName === "github.mergePr") {
    const branch = typeof input.branch === "string" ? `&branch=${input.branch}` : "";
    return `mandate:github:merge?${branch ? `branch=${input.branch}&` : ""}repo=github:${String(input.repo)}`;
  }
  return null;
}

describe("@sibylline-labs/mandate-executor", () => {
  let authenticator: SoftAuthenticator;
  let rootProof: MandateOfflineProof;
  let attenuatedProof: MandateOfflineProof;

  beforeAll(async () => {
    authenticator = await createSoftAuthenticator({ rpId: RP_ID, origin: ORIGIN });
    const agentKeys = await generateP256KeyPair();
    const agentJwk = await exportPublicJwk(agentKeys.publicKey);
    const rootReq: MandateRootRequest = {
      request_id: "01J00000000000000000000010",
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000010" },
      iat: NOW - 60,
      exp: NOW + 3600,
      max_depth: 2,
      max_uses: 3,
      scopes: [
        "mandate:refund:issue?amount_cents=10000&currencies=EUR,USD",
        "mandate:github:merge?repo=github:acme",
      ],
      cnf: { jwk: agentJwk },
    };
    rootProof = await authenticator.signRootProof(rootReq);
    const child = await attenuateOfflineProof(
      rootProof,
      agentKeys.privateKey,
      {
        scopes: [
          "mandate:refund:issue?amount_cents=5000&currencies=USD",
          "mandate:github:merge?branch=main&repo=github:acme/payments",
        ],
        max_depth: 1,
        max_uses: 2,
        exp: NOW + 1800,
        iat: NOW - 10,
      },
      { registry: DEMO_REGISTRY },
    );
    if (!child.ok) throw new Error(`attenuate failed: ${child.code}`);
    attenuatedProof = child.proof;
  });

  // admits: integration: verifies lazy verifier construction performs zero network I/O and Tier 1 offline Approval<Input> enforces int/set/ref/max_uses and tamper rejection.
  test("createMandateVerifier is lazy and createMandateApproval enforces Tier 1 offline bounds, max_uses, and tamper denial", async () => {
    let fetchInvoked = false;
    const verifier = createMandateVerifier({
      registry: DEMO_REGISTRY,
      now: () => NOW,
      offline: { expectedRpId: RP_ID, expectedOrigin: ORIGIN, enrolledRootKeys: [authenticator.publicKeyJwk] },
      online: {
        client: {
          baseUrl: "https://authority.example.com",
          fetch: (async () => { fetchInvoked = true; throw new Error("unexpected"); }) as unknown as typeof fetch,
        },
      },
      signUrl: ({ scope }) => `https://signer.example.com/sign?scope=${encodeURIComponent(scope)}`,
    });
    expect(fetchInvoked).toBe(false);

    const requiredEvents: Array<MandateRequiredPayload> = [];
    const decisions: Array<MandateApprovalDecisionEvent> = [];
    const approval = createMandateApproval(mapTool, verifier, {
      onMissing: "user-approval",
      onMandateRequired: (req) => { requiredEvents.push(req); },
      onDecision: (ev) => { decisions.push(ev); },
    });
    const signal = new AbortController().signal;

    // In-bounds refund + in-bounds github merge succeed autonomously ("approved")
    expect(
      await approval({ toolName: "refunds.issue", toolInput: { amountCents: 2500, currency: "USD", _mandate: attenuatedProof }, signal }),
    ).toBe("approved");
    expect(
      await approval({ toolName: "github.mergePr", toolInput: { repo: "acme/payments", branch: "main", _mandate: attenuatedProof }, signal }),
    ).toBe("approved");

    // 3rd call exceeds max_uses=2 -> escalates via onMissing ("user-approval") and emits sign_url
    expect(
      await approval({ toolName: "refunds.issue", toolInput: { amountCents: 100, currency: "USD", _mandate: attenuatedProof }, signal }),
    ).toBe("user-approval");
    expect(requiredEvents.at(-1)?.code).toBe("exhausted");
    expect(requiredEvents.at(-1)?.sign_url).toContain("https://signer.example.com/sign");

    // Tampered proof MUST ALWAYS return "denied" even when onMissing is "user-approval", and must NOT mint sign_url
    const tampered: MandateOfflineProof = {
      ...attenuatedProof,
      root: {
        ...attenuatedProof.root,
        webauthn: { ...attenuatedProof.root.webauthn, signature: "AAAA" },
      },
    };
    expect(
      await approval({ toolName: "refunds.issue", toolInput: { amountCents: 100, currency: "USD", _mandate: tampered }, signal }),
    ).toBe("denied");
    expect(requiredEvents.at(-1)?.code).toBe("invalid_signature");
    expect(requiredEvents.at(-1)?.sign_url).toBeNull();

    // Unmapped read tool returns "approved"
    expect(await approval({ toolName: "refunds.list", toolInput: {}, signal })).toBe("approved");
    expect(decisions.length).toBe(5);
  });

  // admits: integration: executes real apps@0.0.1-beta.143 router, dynamicRouter, withMandateApprovals, withMandateApproval, and defineApp preserving Symbol(apps.Router) identity.
  test("withMandateApprovals and withMandateApproval wrap real Executor static and dynamic routers cleanly", async () => {
    const authority = createMemoryAuthority({
      registry: DEMO_REGISTRY,
      now: () => NOW,
      issuer: "https://authority.example.com",
      signUrlBase: "https://authority.example.com/requests",
      rpId: RP_ID,
      origin: ORIGIN,
    });
    authority.registerPasskey(authenticator.credentialId, authenticator.publicKeyJwk);

    const verifier = createMandateVerifier({
      registry: DEMO_REGISTRY,
      now: () => NOW,
      offline: { expectedRpId: RP_ID, expectedOrigin: ORIGIN, enrolledRootKeys: [authenticator.publicKeyJwk] },
      online: {
        authority,
        defaultSession: "executor:session-1",
        verifyStamp: { enabled: true, expectedOrgId: authority.orgId, expectedIssuer: authority.issuer },
        requestOnDenied: true,
      },
    });

    const issueRefund = mutation(
      {
        description: "Issue refund",
        input: object({ orderId: string(), amountCents: number(), currency: string(), _mandate: string().optional() }),
        output: object({ refunded: number() }),
      },
      async (_ctx, { amountCents }) => ({ refunded: amountCents }),
    );
    const listRefunds = query({ description: "List refunds", input: object({}), output: object({}) }, async () => ({}));
    const staticTools = router({ refunds: router({ issue: issueRefund, list: listRefunds }) });

    const guardedStatic = withMandateApprovals(staticTools, mapTool, verifier, {
      filter: (op) => op.kind === "mutation",
    });
    const singleGuarded = withMandateApproval(issueRefund, mapTool, verifier);

    const dynTools = dynamicRouter({
      list: async () => [{ name: "refunds.issue", description: "Dynamic refund", inputSchema: { type: "object", properties: {} } }],
      resolve: async (name) => (name === "refunds.issue" ? issueRefund : undefined),
    });
    const guardedDynamic = withMandateApprovals(dynTools, mapTool, verifier);

    const appStatic = defineApp({}, { tools: guardedStatic });
    const appDynamic = defineApp({}, { tools: guardedDynamic });

    expect(Object.getOwnPropertySymbols(guardedStatic).map(String)).toContain("Symbol(apps.Router)");
    expect(Object.getOwnPropertySymbols(singleGuarded).map(String)).toContain("Symbol(apps.Operation)");
    expect(typeof appStatic).toBe("object");
    expect(typeof appDynamic).toBe("object");

    // Tier 2 online spend + revocation + bearer redaction via guardMandateHandler
    const rootReq: MandateRootRequest = {
      request_id: "01J00000000000000000000011",
      principal: { _tag: "member", member_id: "mem_01J00000000000000000000010" },
      iat: NOW - 10,
      exp: NOW + 3600,
      max_depth: 1,
      max_uses: 2,
      scopes: ["mandate:refund:issue?amount_cents=3000&currencies=USD"],
    };
    const wa = await authenticator.signChallengeContract(await rootRequestDigest(rootReq));
    const minted = await authority.mintRoot({ request: rootReq, assertion: wa });
    if (minted._tag !== "minted") throw new Error(`mintRoot failed: ${minted.code}`);

    const guardedFn = guardMandateHandler(
      "refunds.issue",
      async (_ctx, input: { amountCents: number; currency: string; _mandate?: string }) => ({ refunded: input.amountCents }),
      mapTool,
      verifier,
    );

    const granted = await guardedFn({}, { amountCents: 2000, currency: "USD", _mandate: minted.handle });
    expect(granted.ok).toBe(true);
    if (granted.ok) {
      expect(granted.value.refunded).toBe(2000);
      expect(granted.mandate?.tier).toBe("online");
      expect(granted.mandate?.stamp?.attestation).toBeDefined();
    }

    // Exceeding amount_cents returns structured mandate_required + real sign_url and never leaks handle
    const exceeded = await guardedFn({}, { amountCents: 9999, currency: "USD", _mandate: minted.handle });
    expect(exceeded.ok).toBe(false);
    if (!exceeded.ok) {
      expect(exceeded.error).toBe("mandate_required");
      expect(exceeded.code).toBe("not_covered");
      expect(exceeded.sign_url).toStartWith("https://authority.example.com/requests/");
      expect(exceeded.request_id).not.toBeNull();
      expect(JSON.stringify(exceeded)).not.toContain(minted.handle);
      expect(JSON.stringify(exceeded)).not.toContain("mnd_");
    }

    // Revoke mandate -> denied immediately with zero sign_url (tamper/revoked class)
    await authority.revoke(minted.mandate_id);
    const revoked = await guardedFn({}, { amountCents: 500, currency: "USD", _mandate: minted.handle });
    expect(revoked.ok).toBe(false);
    if (!revoked.ok) {
      expect(revoked.code).toBe("revoked");
      expect(revoked.sign_url).toBeNull();
    }

    // stripCredentialFromInput strips transport fields cleanly
    expect(stripCredentialFromInput({ orderId: "ord_1", _mandate: minted.handle, _mandateSession: "s1" })).toEqual({
      orderId: "ord_1",
    });
  });

  // admits: boundary-io: exercises real HTTP createAuthorityClient against a loopback Authority server (use, JWKS stamp verify, session lock mandate_out_of_path, and createRequest sign_url).
  test("Tier 2 online HTTP createAuthorityClient verifies stamps, enforces session lock, and requests sign_url over loopback HTTP", async () => {
    const authority = createMemoryAuthority({
      registry: DEMO_REGISTRY,
      now: () => NOW,
      issuer: "https://authority.example.com",
      signUrlBase: "https://authority.example.com/sign",
      rpId: RP_ID,
      origin: ORIGIN,
    });
    authority.registerPasskey(authenticator.credentialId, authenticator.publicKeyJwk);

    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: async (req) => {
        const url = new URL(req.url);
        if (req.method === "GET" && url.pathname === "/.well-known/jwks.json") {
          return Response.json(await authority.jwks());
        }
        if (req.method === "POST" && url.pathname === "/v1/mandates/use") {
          const body = (await req.json()) as Parameters<typeof authority.use>[0];
          const res = await authority.use(body);
          return Response.json(res, { status: res._tag === "granted" ? 200 : 403 });
        }
        if (req.method === "POST" && url.pathname === "/v1/mandates/requests") {
          const body = (await req.json()) as Parameters<typeof authority.createRequest>[0];
          const created = await authority.createRequest(body);
          return Response.json(created, { status: 201 });
        }
        return new Response("Not Found", { status: 404 });
      },
    });

    try {
      const rootReq: MandateRootRequest = {
        request_id: "01J00000000000000000000012",
        principal: { _tag: "member", member_id: "mem_01J00000000000000000000010" },
        iat: NOW - 10,
        exp: NOW + 3600,
        max_depth: 1,
        max_uses: 2,
        scopes: ["mandate:refund:issue?amount_cents=1000&currencies=USD"],
      };
      const wa = await authenticator.signChallengeContract(await rootRequestDigest(rootReq));
      const minted = await authority.mintRoot({ request: rootReq, assertion: wa });
      if (minted._tag !== "minted") throw new Error(`mintRoot failed: ${minted.code}`);

      const verifier = createMandateVerifier({
        registry: DEMO_REGISTRY,
        now: () => NOW,
        online: {
          client: {
            baseUrl: `http://127.0.0.1:${server.port}`,
            allowInsecureHttp: true,
          },
          verifyStamp: { enabled: true, expectedOrgId: authority.orgId, expectedIssuer: authority.issuer },
          requestOnDenied: true,
        },
      });
      const guarded = guardMandateHandler(
        "refunds.issue",
        async (_ctx, input: { amountCents: number; currency: string; _mandate?: string; _mandateSession?: string }) => ({
          refunded: input.amountCents,
        }),
        mapTool,
        verifier,
      );

      // 1. First call binds handle to session-alpha and succeeds with verified JWKS stamp
      const first = await guarded({}, { amountCents: 600, currency: "USD", _mandate: minted.handle, _mandateSession: "session-alpha" });
      expect(first.ok).toBe(true);

      // 2. Replaying handle from session-beta triggers mandate_out_of_path (tamper -> denied, no sign_url)
      const hijacked = await guarded({}, { amountCents: 600, currency: "USD", _mandate: minted.handle, _mandateSession: "session-beta" });
      expect(hijacked.ok).toBe(false);
      if (!hijacked.ok) {
        expect(hijacked.code).toBe("mandate_out_of_path");
        expect(hijacked.sign_url).toBeNull();
      }

      // 3. Exceeded amount from original session requests a real sign_url over HTTP
      const exceeded = await guarded({}, { amountCents: 2500, currency: "USD", _mandate: minted.handle, _mandateSession: "session-alpha" });
      expect(exceeded.ok).toBe(false);
      if (!exceeded.ok) {
        expect(exceeded.code).toBe("not_covered");
        expect(exceeded.sign_url).toStartWith("https://authority.example.com/sign/");
      }
    } finally {
      server.stop(true);
    }
  });
});
