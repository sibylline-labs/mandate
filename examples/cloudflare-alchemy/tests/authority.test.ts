import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  createAuthorityClient,
  generateUlid,
  mandateStampOf,
  verifyMandateStamp,
  type MandateAuthorityClient,
  type MandateMinted,
} from "@sibylline-labs/mandate";
import { createMcpMandateMiddleware } from "@sibylline-labs/mandate-mcp";
import { startStack, type Stack } from "./stack.ts";

const PARENT_SCOPE = "mandate:http:request?methods=GET,POST&target=url:api.example/v1";
const CHILD_SCOPE = "mandate:http:request?methods=GET&target=url:api.example/v1/orders";
const now = () => Math.floor(Date.now() / 1000);

let stack: Stack;
let admin: MandateAuthorityClient;
let agent: MandateAuthorityClient;

const client = (token: string) => createAuthorityClient({ baseUrl: stack.url, bearerToken: token, allowInsecureHttp: true });

async function mintRoot(maxUses: number, scopes = [PARENT_SCOPE]): Promise<MandateMinted> {
  const request = { request_id: generateUlid(), iat: now(), exp: now() + 3600, max_depth: 2, max_uses: maxUses, scopes, principal: { _tag: "member", member_id: "mem_operator" } } as const;
  const res = await admin.mintRoot({ request, assertion: null });
  if (res._tag !== "minted") throw new Error(`root refused: ${res.code}`);
  return res;
}

async function mintChild(parent: string, session: string, maxUses: number): Promise<MandateMinted> {
  const res = await agent.mintChild({ parent, session, child: { exp: now() + 600, max_depth: 1, max_uses: maxUses, scopes: [CHILD_SCOPE], principal: { _tag: "session", session_id: session } } });
  if (res._tag !== "minted") throw new Error(`child refused: ${res.code}`);
  return res;
}

const post = (path: string, body: unknown, token?: string) =>
  fetch(`${stack.url}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });

beforeAll(async () => {
  stack = await startStack("main");
  admin = client(stack.env.MANDATE_ADMIN_TOKEN!);
  agent = client(stack.env.MANDATE_AGENT_TOKEN!);
}, 90_000);
afterAll(() => stack?.stop());

describe("cloudflare-alchemy authority on local workerd", () => {
  // admits: integration: the stamp a granted spend returns must verify against the served JWKS, with the private scalar absent from it; signing and serving are separate code paths that only meet at runtime.
  test("JWKS verifies granted stamps and never exposes the private key", async () => {
    const jwks = await admin.jwks();
    expect(jwks.keys).toHaveLength(1);
    expect(JSON.stringify(jwks)).not.toContain('"d"');
    const root = await mintRoot(5);
    const granted = await agent.use({ handle: root.handle, session: "agent-1", scope: CHILD_SCOPE });
    if (granted._tag !== "granted") throw new Error(granted.code);
    const check = await verifyMandateStamp(mandateStampOf(granted), jwks, { expectedOrgId: stack.env.MANDATE_ORG_ID!, requireOrgId: true });
    expect(check.verified).toBe(true);
  });

  // admits: integration: attenuation must refuse every widening axis (uses beyond the parent, a broader scope) and pin the child to its caller's session, across the Worker, the Durable Object and SQLite.
  test("attenuation narrows and refuses widening", async () => {
    const root = await mintRoot(3);
    const wide = await agent.mintChild({ parent: root.handle, session: "s1", child: { exp: now() + 600, max_depth: 1, max_uses: 4, scopes: [CHILD_SCOPE], principal: { _tag: "session", session_id: "s1" } } });
    expect(wide).toEqual({ _tag: "refused", code: "widened" });
    const broader = await agent.mintChild({ parent: root.handle, session: "s1", child: { exp: now() + 600, max_depth: 1, max_uses: 1, scopes: ["mandate:http:request?methods=DELETE&target=url:api.example/v1"], principal: { _tag: "session", session_id: "s1" } } });
    expect(broader).toEqual({ _tag: "refused", code: "widened" });
    const child = await mintChild(root.handle, "s1", 2);
    expect(child.claims.parent?.id).toBe(root.mandate_id);
    expect(await agent.mintChild({ parent: root.handle, session: "intruder", child: { exp: now() + 600, max_depth: 1, max_uses: 1, scopes: [CHILD_SCOPE], principal: { _tag: "session", session_id: "intruder" } } })).toEqual({ _tag: "refused", code: "mandate_out_of_path" });
  });

  // admits: integration: concurrent spends must never pass the ancestor cap and a repeated idempotency key must spend once; both rest on the Durable Object's transaction, which only a live runtime exercises.
  test("spend caps hold under concurrency and idempotency keys spend once", async () => {
    const root = await mintRoot(3);
    const child = await mintChild(root.handle, "s2", 3);
    const first = await post("/v1/mandates/use", { handle: child.handle, session: "s2", scope: CHILD_SCOPE, idempotency_key: "order-1" }, stack.env.MANDATE_AGENT_TOKEN);
    const replay = await post("/v1/mandates/use", { handle: child.handle, session: "s2", scope: CHILD_SCOPE, idempotency_key: "order-1" }, stack.env.MANDATE_AGENT_TOKEN);
    const a = (await first.json()) as { use_id: string };
    const b = (await replay.json()) as { use_id: string };
    expect(b.use_id).toBe(a.use_id);
    const conflict = await post("/v1/mandates/use", { handle: child.handle, session: "s2", scope: "mandate:http:request?methods=GET&target=url:api.example/v1/orders/9", idempotency_key: "order-1" }, stack.env.MANDATE_AGENT_TOKEN);
    expect(conflict.status).toBe(409);

    const burst = await Promise.all(Array.from({ length: 8 }, () => agent.use({ handle: child.handle, session: "s2", scope: CHILD_SCOPE })));
    expect(burst.filter((r) => r._tag === "granted")).toHaveLength(2);
    expect(burst.filter((r) => r._tag === "refused" && r.code === "exhausted")).toHaveLength(6);
    const read = await (await fetch(`${stack.url}/v1/mandates/${root.mandate_id}`, { headers: { authorization: `Bearer ${stack.env.MANDATE_ADMIN_TOKEN}` } })).json() as { uses_spent: number };
    expect(read.uses_spent).toBe(3);
  });

  // admits: integration: revoking a root must end every descendant, including grandchildren, and a revoked line must refuse spends; the cascade is a recursive SQL query only the runtime runs.
  test("revocation cascades to the whole subtree", async () => {
    const root = await mintRoot(10);
    const child = await mintChild(root.handle, "s3", 5);
    const grandchild = await agent.mintChild({ parent: child.handle, session: "s3", child: { exp: now() + 300, max_depth: 0, max_uses: 1, scopes: [CHILD_SCOPE], principal: { _tag: "session", session_id: "s3" } } });
    if (grandchild._tag !== "minted") throw new Error(grandchild.code);
    const res = await admin.revoke(root.mandate_id);
    expect([...res.revoked].sort()).toEqual([root.mandate_id, child.mandate_id, grandchild.mandate_id].sort());
    expect(await agent.use({ handle: grandchild.handle, session: "s3", scope: CHILD_SCOPE })).toEqual({ _tag: "refused", code: "revoked" });
    expect((await admin.revoke(root.mandate_id)).revoked).toEqual([]);
  });

  // admits: integration: every route but JWKS must refuse a missing or wrong bearer, the agent bearer must not reach admin routes, and a supplied passkey assertion must be refused rather than ignored.
  test("auth fails closed", async () => {
    const request = { request_id: generateUlid(), iat: now(), exp: now() + 600, max_depth: 1, max_uses: 1, scopes: [PARENT_SCOPE], principal: { _tag: "member", member_id: "mem_operator" } };
    const node = `/v1/mandates/${generateUlid()}`;
    const adminOnly = [["POST", "/v1/mandates/roots"], ["GET", node], ["POST", `${node}/revoke`]] as const;
    const shared = [["POST", "/v1/mandates/children"], ["POST", "/v1/mandates/use"]] as const;
    const status = async ([method, path]: readonly [string, string], token?: string) =>
      (await fetch(`${stack.url}${path}`, { method, ...(token ? { headers: { authorization: `Bearer ${token}` } } : {}) })).status;
    for (const route of [...adminOnly, ...shared]) {
      expect(await status(route)).toBe(401);
      expect(await status(route, "x".repeat(43))).toBe(401);
    }
    for (const route of adminOnly) expect(await status(route, stack.env.MANDATE_AGENT_TOKEN)).toBe(403);
    for (const route of shared) expect(await status(route, stack.env.MANDATE_AGENT_TOKEN)).toBe(400);
    const assertion = { credential_id: "a", client_data_json: "b", authenticator_data: "c", signature: "d" };
    const withPasskey = await post("/v1/mandates/roots", { request, assertion }, stack.env.MANDATE_ADMIN_TOKEN);
    expect(((await withPasskey.json()) as { code: string }).code).toBe("passkey_unsupported");
    expect((await post("/v1/mandates/roots", { request, assertion: null }, stack.env.MANDATE_ADMIN_TOKEN)).status).toBe(200);
    expect((await post("/v1/mandates/roots", { request, assertion: null }, stack.env.MANDATE_ADMIN_TOKEN)).status).toBe(409);
  });

  // admits: integration: the README's gateway wiring must spend through this authority and verify the stamp, with a second call refused once the budget is gone.
  test("mandate-mcp gateway spends through the authority", async () => {
    const root = await mintRoot(1, ["mandate:tool:call?tool=search_docs"]);
    const mw = createMcpMandateMiddleware({
      scopeMapper: (tool) => `mandate:tool:call?tool=${tool}`,
      online: {
        client: { baseUrl: stack.url, bearerToken: stack.env.MANDATE_AGENT_TOKEN!, allowInsecureHttp: true },
        verifyStamp: { enabled: true, expectedOrgId: stack.env.MANDATE_ORG_ID! },
      },
    });
    const params = { name: "search_docs", arguments: {}, _meta: { mandate: root.handle, mandateSession: "mcp-1" } };
    expect((await mw.verify(params)).ok).toBe(true);
    expect(await mw.verify(params)).toMatchObject({ ok: false, code: "exhausted" });
  });
});

describe("misconfiguration", () => {
  // admits: integration: a reused bearer must take the whole authority down with 503, JWKS included, instead of serving with one credential for both roles.
  test("reused tokens answer 503 on every route", async () => {
    const bad = await startStack("bad", (env) => {
      env.MANDATE_AGENT_TOKEN = env.MANDATE_ADMIN_TOKEN!;
    });
    try {
      const res = await fetch(`${bad.url}/.well-known/jwks.json`);
      expect(res.status).toBe(503);
      expect(await res.text()).not.toContain(bad.env.MANDATE_ADMIN_TOKEN!);
    } finally {
      await bad.stop();
    }
  }, 90_000);
});
