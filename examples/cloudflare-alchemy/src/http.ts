/** Bearer authentication, bounded body parsing and RFC 7807 responses. */

import type { AuthorityConfig } from "./config.ts";

const MAX_BODY_BYTES = 32_768;

/** An expected failure, rendered as `application/problem+json` with a stable `code`. */
export class HttpProblem extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    detail: string,
  ) {
    super(detail);
    this.name = "HttpProblem";
  }
}

export const json = (data: unknown, headers: Record<string, string> = {}): Response =>
  Response.json(data, { headers: { "cache-control": "no-store", ...headers } });

export const problem = (status: number, code: string, detail: string): Response =>
  new Response(JSON.stringify({ type: `urn:hera:error:${code}`, title: code, status, detail, code }), {
    status,
    headers: {
      "content-type": "application/problem+json",
      "cache-control": "no-store",
      ...(status === 401 ? { "www-authenticate": "Bearer" } : {}),
    },
  });

const digest = (value: string) => crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));

/** Compares fixed-length digests, so neither the token's length nor a matching prefix shows in timing. */
async function matches(presented: string, expected: string): Promise<boolean> {
  const [a, b] = await Promise.all([digest(presented), digest(expected)]);
  return crypto.subtle.timingSafeEqual(a, b);
}

export type Role = "admin" | "agent";

/** The caller's role, or a 401 for an absent, malformed or unknown bearer. */
export async function authenticate(request: Request, config: AuthorityConfig): Promise<Role> {
  const token = /^Bearer ([A-Za-z0-9_-]{1,256})$/i.exec(request.headers.get("authorization") ?? "")?.[1] ?? "";
  const [admin, agent] = await Promise.all([matches(token, config.adminToken), matches(token, config.agentToken)]);
  if (admin) return "admin";
  if (agent) return "agent";
  throw new HttpProblem(401, "unauthorized", "A valid bearer token is required");
}

/** Read a JSON object body of at most 32 KiB, counting the bytes that actually arrive. */
export async function readBody(request: Request): Promise<Record<string, unknown>> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of request.body ?? []) {
    size += chunk.byteLength;
    if (size > MAX_BODY_BYTES) throw new HttpProblem(413, "body_too_large", `Request body exceeds ${MAX_BODY_BYTES} bytes`);
    chunks.push(chunk);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(await new Blob(chunks).text());
  } catch {
    parsed = null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new HttpProblem(400, "invalid_request", "Request body must be a JSON object");
  }
  return parsed as Record<string, unknown>;
}
