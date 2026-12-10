/**
 * Shared pure-Fetch HTTP transport helpers for payment-rail adapters.
 *
 * Enforces HTTPS by default (`allowInsecureHttp` opt-in for local tests),
 * validates path identifiers against traversal, performs one attempt per call,
 * parses untrusted bodies as `unknown`, and redacts secrets from every error.
 */

import type { FetchLike } from "./types.js";
import { redactPaymentText } from "./redact.js";

const PATH_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const RESPONSE_HEADERS_KEPT = ["content-type", "x-request-id", "cf-ray", "retry-after"] as const;

export interface RailHttpResponse {
  readonly status: number;
  readonly ok: boolean;
  readonly data: unknown;
  readonly headers: Readonly<Record<string, string>>;
}

export interface RailHttpFailure {
  readonly ok: false;
  readonly status: number;
  readonly code: "network_error" | "invalid_response";
  readonly detail: string;
}

export type RailFetchOutcome =
  | ({ readonly ok: true } & { readonly response: RailHttpResponse })
  | RailHttpFailure;

/** Validate and normalize a rail API base URL (bare https:// by default). */
export function normalizeRailBaseUrl(raw: string, allowInsecureHttp: boolean, label: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new TypeError(`${label}: baseUrl is not a valid URL`);
  }
  const allowedProto = parsed.protocol === "https:" || (allowInsecureHttp && parsed.protocol === "http:");
  if (!allowedProto || parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new TypeError(`${label}: baseUrl must be a bare https:// URL (no credentials, query, or hash)`);
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, "");
}

/** Validate and encode a single path segment identifier (blocks path traversal). */
export function encodePathId(raw: string, label: string): string | null {
  if (typeof raw !== "string" || !PATH_ID_RE.test(raw) || raw === "." || raw === "..") {
    return null;
  }
  return encodeURIComponent(raw);
}

/** Narrow an unknown value to a plain key-value record. */
export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Extract an upstream error code/message from an untrusted body, redacted safely. */
export function extractUpstreamError(
  status: number,
  data: unknown,
  secrets: ReadonlyArray<string>,
): { readonly upstreamCode: string | null; readonly detail: string } {
  let upstreamCode: string | null = null;
  let message: string | null = null;
  if (isPlainRecord(data)) {
    if (typeof data.code === "string") upstreamCode = data.code;
    else if (typeof data.error === "string") upstreamCode = data.error;
    else if (isPlainRecord(data.error) && typeof data.error.code === "string") upstreamCode = data.error.code;

    if (typeof data.message === "string") message = data.message;
    else if (typeof data.detail === "string") message = data.detail;
    else if (typeof data.error_description === "string") message = data.error_description;
    else if (isPlainRecord(data.error) && typeof data.error.message === "string") message = data.error.message;
  }
  const raw = message
    ? `Upstream rail returned HTTP ${status}${upstreamCode ? ` (${upstreamCode})` : ""}: ${message}`
    : `Upstream rail returned HTTP ${status}${upstreamCode ? ` (${upstreamCode})` : ""}`;
  return {
    upstreamCode,
    detail: redactPaymentText(raw, secrets),
  };
}

/** Execute one Fetch HTTP call against an upstream payment rail with safe JSON parsing. */
export async function fetchRailJson(
  fetchFn: FetchLike,
  url: string,
  init: {
    readonly method: "GET" | "POST" | "PUT" | "DELETE";
    readonly headers: Readonly<Record<string, string>>;
    readonly body?: unknown;
  },
  secrets: ReadonlyArray<string>,
): Promise<RailFetchOutcome> {
  const isForm = init.body instanceof URLSearchParams;
  const headers: Record<string, string> = {
    accept: "application/json",
    ...(init.body !== undefined
      ? { "content-type": isForm ? "application/x-www-form-urlencoded" : "application/json" }
      : {}),
    ...init.headers,
  };

  let res: Response;
  try {
    res = await fetchFn(url, {
      method: init.method,
      headers,
      ...(init.body !== undefined ? { body: isForm ? init.body.toString() : JSON.stringify(init.body) } : {}),
    });
  } catch (err) {
    const name = err instanceof Error ? err.name : "NetworkError";
    return {
      ok: false,
      status: 0,
      code: "network_error",
      detail: redactPaymentText(`Rail HTTP request failed (${name})`, secrets),
    };
  }

  const keptHeaders: Record<string, string> = {};
  for (const name of RESPONSE_HEADERS_KEPT) {
    const value = res.headers.get(name);
    if (value !== null) keptHeaders[name] = value;
  }

  const text = await res.text();
  if (text.length === 0) {
    return {
      ok: true,
      response: { status: res.status, ok: res.ok, data: null, headers: keptHeaders },
    };
  }

  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    if (!res.ok) {
      return {
        ok: true,
        response: { status: res.status, ok: false, data: { message: text.slice(0, 200) }, headers: keptHeaders },
      };
    }
    return {
      ok: false,
      status: res.status,
      code: "invalid_response",
      detail: redactPaymentText(`Upstream rail returned non-JSON body (HTTP ${res.status})`, secrets),
    };
  }

  return {
    ok: true,
    response: { status: res.status, ok: res.ok, data, headers: keptHeaders },
  };
}
