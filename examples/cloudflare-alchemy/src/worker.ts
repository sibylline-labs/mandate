/**
 * The authority's HTTP surface, matching the routes `createAuthorityClient` calls:
 *
 *   GET  /.well-known/jwks.json      public
 *   POST /v1/mandates/roots          admin
 *   POST /v1/mandates/children       agent or admin
 *   POST /v1/mandates/use            agent or admin
 *   GET  /v1/mandates/:id            admin
 *   POST /v1/mandates/:id/revoke     admin
 *
 * The Worker checks configuration, transport and the bearer, then validates the body.
 * Every decision about a mandate is made in the Durable Object.
 */

import {
  holdsMandateBearer,
  isMandateChildTerms,
  isMandateId,
  isMandateRootRequest,
  isMandateSessionId,
  type MandateRefusalCode,
} from "@sibylline-labs/mandate";
import type { WorkerEnv } from "../alchemy.run.ts";
import type { MandateAuthority } from "./authority.ts";
import { ConfigError, loadConfig, publicJwks, type AuthorityConfig } from "./config.ts";
import { authenticate, HttpProblem, json, problem, readBody, type Role } from "./http.ts";

export { MandateAuthority } from "./authority.ts";

const IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9._:/-]{1,255}$/;
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

function allow(role: Role, allowed: ReadonlyArray<Role>): void {
  if (!allowed.includes(role)) throw new HttpProblem(403, "forbidden", "This bearer may not call this route");
}

function refusal(code: MandateRefusalCode): Response {
  return problem(code === "unknown_mandate" ? 404 : 403, code, `Mandate refused: ${code}`);
}

const invalid = (what: string) => new HttpProblem(400, "invalid_request", `Invalid ${what}`);

function useInput(body: Record<string, unknown>) {
  const { handle, session, scope, idempotency_key: key } = body;
  if (typeof handle !== "string" || !isMandateSessionId(session) || typeof scope !== "string") throw invalid("use request");
  if (key !== undefined && (typeof key !== "string" || !IDEMPOTENCY_KEY_RE.test(key) || holdsMandateBearer(key))) {
    throw invalid("idempotency_key");
  }
  return { handle, session, scope, idempotency_key: key ?? null };
}

async function route(request: Request, url: URL, config: AuthorityConfig, authority: DurableObjectStub<MandateAuthority>) {
  const { method } = request;
  const path = url.pathname;
  if (method === "GET" && path === "/.well-known/jwks.json") {
    return json(publicJwks(config), { "cache-control": "public, max-age=300" });
  }
  if (!path.startsWith("/v1/mandates/")) throw new HttpProblem(404, "not_found", "No such route");
  const role = await authenticate(request, config);

  if (method === "POST" && path === "/v1/mandates/roots") {
    allow(role, ["admin"]);
    const { request: root, assertion } = await readBody(request);
    if (assertion !== null && assertion !== undefined) {
      throw new HttpProblem(400, "passkey_unsupported", "This authority issues roots on the admin bearer; send assertion: null");
    }
    if (!isMandateRootRequest(root)) throw invalid("root request");
    const result = await authority.mintRoot(config, root);
    if (result._tag === "refused") return refusal(result.code);
    if (result._tag === "request_replayed") {
      return problem(409, "request_replayed", `request_id already minted mandate ${result.mandate_id}`);
    }
    return json(result);
  }
  if (method === "POST" && path === "/v1/mandates/children") {
    allow(role, ["agent", "admin"]);
    const { parent, session, child } = await readBody(request);
    if (typeof parent !== "string" || !isMandateSessionId(session) || !isMandateChildTerms(child)) throw invalid("child request");
    const result = await authority.mintChild(config, { parent, session, child });
    return result._tag === "refused" ? refusal(result.code) : json(result);
  }
  if (method === "POST" && path === "/v1/mandates/use") {
    allow(role, ["agent", "admin"]);
    const result = await authority.use(config, url.origin, useInput(await readBody(request)));
    if (result._tag === "refused") return refusal(result.code);
    if (result._tag === "idempotency_conflict") {
      return problem(409, "idempotency_conflict", "idempotency_key was already used for a different scope");
    }
    return json(result);
  }

  const match = /^\/v1\/mandates\/([^/]+)(\/revoke)?$/.exec(path);
  if (match === null || !isMandateId(match[1])) throw new HttpProblem(404, "not_found", "No such route");
  allow(role, ["admin"]);
  const id = match[1];
  if (method === "POST" && match[2] !== undefined) {
    const revoked = await authority.revoke(id);
    return revoked === null ? refusal("unknown_mandate") : json(revoked);
  }
  if (method === "GET" && match[2] === undefined) {
    const node = await authority.read(id);
    return node === null ? refusal("unknown_mandate") : json(node);
  }
  throw new HttpProblem(405, "method_not_allowed", "Method not allowed");
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const url = new URL(request.url);
    try {
      if (url.protocol !== "https:" && !LOOPBACK.has(url.hostname)) {
        throw new HttpProblem(403, "insecure_transport", "Use https://");
      }
      const config = await loadConfig(env);
      return await route(request, url, config, env.AUTHORITY.getByName("authority"));
    } catch (err) {
      if (err instanceof HttpProblem) return problem(err.status, err.code, err.message);
      if (err instanceof ConfigError) {
        console.error(`authority misconfigured: ${err.message}`);
        return problem(503, "authority_misconfigured", "The authority is not configured");
      }
      console.error(`authority error: ${err instanceof Error ? err.name : "unknown"}`);
      return problem(500, "internal_error", "Internal error");
    }
  },
};
