/**
 * Zero-dependency Fetch HTTP client for Tier 2 Mandate Online Authorities (`mandate-authority@1`).
 *
 * Lazy constructor (performs zero I/O on creation), enforces HTTPS by default,
 * sends credentials strictly to the configured `baseUrl`, and redacts bearers
 * from every thrown error.
 */

import type {
  MandateClaimResult,
  MandateMintChildRequest,
  MandateMintResult,
  MandateMintRootRequest,
  MandateRequestCreate,
  MandateRequestCreated,
  MandateRequestList,
  MandateRequestSign,
  MandateRequestSignResult,
  MandateUseRequest,
  MandateUseResult,
} from "../claims/index.js";
import type { MandateJwks } from "../crypto/index.js";
import {
  MANDATE_REFUSAL_CODES,
  MANDATE_REQUEST_REFUSAL_CODES,
  holdsMandateBearer,
  redactSecrets,
  type MandateRefusalCode,
  type MandateRequestRefusalCode,
} from "../errors/index.js";
import { MANDATE_CLAIM_TOKEN_HEADER } from "../scope/index.js";

export interface AuthorityClientOptions {
  /** Base origin of the Authority (must be `https://` unless `allowInsecureHttp` is true). */
  readonly baseUrl: string;
  /** Optional bearer token for authenticating API calls to the Authority. */
  readonly bearerToken?: string;
  /** Optional extra headers sent with every request. */
  readonly headers?: Readonly<Record<string, string>>;
  /** Allow `http://` for local development or loopback tests (default false). */
  readonly allowInsecureHttp?: boolean;
  /** Custom Fetch implementation (defaults to `globalThis.fetch`). */
  readonly fetch?: typeof globalThis.fetch;
}

export class AuthorityClientError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = "AuthorityClientError";
    this.status = status;
    this.code = code;
  }
}

export interface MandateAuthorityClient {
  readonly baseUrl: string;
  readonly jwks: () => Promise<MandateJwks>;
  readonly mintRoot: (body: MandateMintRootRequest) => Promise<MandateMintResult>;
  readonly mintChild: (body: MandateMintChildRequest) => Promise<MandateMintResult>;
  readonly use: (body: MandateUseRequest) => Promise<MandateUseResult>;
  readonly createRequest: (body: MandateRequestCreate) => Promise<MandateRequestCreated>;
  readonly listRequests: () => Promise<MandateRequestList>;
  readonly signRequest: (requestId: string, body: MandateRequestSign) => Promise<MandateRequestSignResult>;
  readonly claimRequest: (requestId: string, claimToken: string) => Promise<MandateClaimResult>;
  readonly revoke: (
    mandateId: string,
    holder?: { readonly handle: string; readonly session: string },
  ) => Promise<{ readonly revoked: ReadonlyArray<string> }>;
  readonly readLeaf: (handle: string, session: string) => Promise<unknown>;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const REFUSAL_SET = new Set<string>(MANDATE_REFUSAL_CODES);
const REQ_REFUSAL_SET = new Set<string>(MANDATE_REQUEST_REFUSAL_CODES);

const MAX_ERROR_CODE_LENGTH = 64;

/** A short snake_case token that holds no credential. Any other `code` from the wire is not repeated. */
const isErrorCode = (v: unknown, secrets: ReadonlyArray<string>): v is string =>
  typeof v === "string" &&
  v.length <= MAX_ERROR_CODE_LENGTH &&
  /^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/.test(v) &&
  !holdsMandateBearer(v) &&
  redactSecrets(v, secrets) === v;

function normalizeBaseUrl(raw: string, allowInsecureHttp: boolean): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new TypeError("createAuthorityClient: baseUrl is not a valid URL");
  }
  const okProtocol = parsed.protocol === "https:" || (allowInsecureHttp && parsed.protocol === "http:");
  if (!okProtocol || parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new TypeError("createAuthorityClient: baseUrl must be a bare https:// origin (no credentials, query, or hash)");
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, "");
}

function encodeSegment(id: string): string {
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(id)) {
    throw new TypeError("Invalid identifier for authority route");
  }
  return encodeURIComponent(id);
}

/** Construct a lazy Tier 2 Online Authority HTTP client. */
export function createAuthorityClient(options: AuthorityClientOptions): MandateAuthorityClient {
  const baseUrl = normalizeBaseUrl(options.baseUrl, options.allowInsecureHttp === true);
  const fetchFn = options.fetch ?? globalThis.fetch;

  async function requestJson(
    method: "GET" | "POST",
    path: string,
    body?: unknown,
    extraHeaders?: Record<string, string>,
    secrets: ReadonlyArray<string> = [],
  ): Promise<{ readonly status: number; readonly data: unknown }> {
    const allSecrets = options.bearerToken ? [options.bearerToken, ...secrets] : secrets;
    const headers: Record<string, string> = {
      accept: "application/json",
      ...(body !== undefined ? { "content-type": "application/json" } : {}),
      ...(options.bearerToken ? { authorization: `Bearer ${options.bearerToken}` } : {}),
      ...options.headers,
      ...extraHeaders,
    };

    let response: Response;
    try {
      response = await fetchFn(`${baseUrl}${path}`, {
        method,
        headers,
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
    } catch (err) {
      const name = err instanceof Error ? err.name : "NetworkError";
      throw new AuthorityClientError(redactSecrets(`Authority request failed (${name})`, allSecrets), 0, "network_error");
    }

    const text = await response.text();
    let data: unknown = null;
    if (text.length > 0) {
      try {
        data = JSON.parse(text);
      } catch {
        throw new AuthorityClientError(
          redactSecrets(`Authority returned non-JSON body (HTTP ${response.status})`, allSecrets),
          response.status,
          "invalid_response",
        );
      }
    }
    return { status: response.status, data };
  }

  function toError(status: number, data: unknown, secrets: ReadonlyArray<string>): AuthorityClientError {
    const allSecrets = options.bearerToken ? [options.bearerToken, ...secrets] : secrets;
    const code = isRecord(data) && isErrorCode(data.code, allSecrets) ? data.code : `http_${status}`;
    const detail = isRecord(data) && typeof data.detail === "string" ? data.detail : `Authority error (${code})`;
    return new AuthorityClientError(redactSecrets(detail, allSecrets), status, code);
  }

  function maybeRefusal(data: unknown): { readonly _tag: "refused"; readonly code: MandateRefusalCode } | null {
    if (isRecord(data) && typeof data.code === "string" && REFUSAL_SET.has(data.code)) {
      return { _tag: "refused", code: data.code as MandateRefusalCode };
    }
    return null;
  }

  function maybeRequestRefusal(data: unknown): { readonly _tag: "request_refused"; readonly code: MandateRequestRefusalCode } | null {
    if (isRecord(data) && typeof data.code === "string" && REQ_REFUSAL_SET.has(data.code)) {
      return { _tag: "request_refused", code: data.code as MandateRequestRefusalCode };
    }
    return null;
  }

  return {
    baseUrl,
    jwks: async () => {
      const { status, data } = await requestJson("GET", "/.well-known/jwks.json");
      if (status < 200 || status >= 300 || !isRecord(data) || !Array.isArray(data.keys)) {
        throw toError(status, data, []);
      }
      return data as unknown as MandateJwks;
    },
    mintRoot: async (body) => {
      const { status, data } = await requestJson("POST", "/v1/mandates/roots", body);
      if (status >= 200 && status < 300) return data as MandateMintResult;
      const refusal = maybeRefusal(data);
      if (refusal !== null) return refusal;
      throw toError(status, data, []);
    },
    mintChild: async (body) => {
      const { status, data } = await requestJson("POST", "/v1/mandates/children", body, undefined, [body.parent]);
      if (status >= 200 && status < 300) return data as MandateMintResult;
      const refusal = maybeRefusal(data);
      if (refusal !== null) return refusal;
      throw toError(status, data, [body.parent]);
    },
    use: async (body) => {
      const { status, data } = await requestJson("POST", "/v1/mandates/use", body, undefined, [body.handle]);
      if (status >= 200 && status < 300) return data as MandateUseResult;
      const refusal = maybeRefusal(data);
      if (refusal !== null) return refusal;
      throw toError(status, data, [body.handle]);
    },
    createRequest: async (body) => {
      const { status, data } = await requestJson("POST", "/v1/mandates/requests", body);
      if (status >= 200 && status < 300) return data as MandateRequestCreated;
      throw toError(status, data, []);
    },
    listRequests: async () => {
      const { status, data } = await requestJson("GET", "/v1/mandates/requests");
      if (status >= 200 && status < 300) return data as MandateRequestList;
      throw toError(status, data, []);
    },
    signRequest: async (requestId, body) => {
      const { status, data } = await requestJson("POST", `/v1/mandates/requests/${encodeSegment(requestId)}/sign`, body);
      if (status >= 200 && status < 300) return data as MandateRequestSignResult;
      const refusal = maybeRefusal(data) ?? maybeRequestRefusal(data);
      if (refusal !== null) return refusal;
      throw toError(status, data, []);
    },
    claimRequest: async (requestId, claimToken) => {
      const { status, data } = await requestJson(
        "GET",
        `/v1/mandates/requests/${encodeSegment(requestId)}/claim`,
        undefined,
        { [MANDATE_CLAIM_TOKEN_HEADER]: claimToken },
        [claimToken],
      );
      if (status >= 200 && status < 300) return data as MandateClaimResult;
      const refusal = maybeRefusal(data) ?? maybeRequestRefusal(data);
      if (refusal !== null) return refusal;
      throw toError(status, data, [claimToken]);
    },
    revoke: async (mandateId, holder) => {
      const secrets = holder ? [holder.handle] : [];
      const { status, data } = await requestJson(
        "POST",
        `/v1/mandates/${encodeSegment(mandateId)}/revoke`,
        holder ?? {},
        undefined,
        secrets,
      );
      if (status >= 200 && status < 300) return data as { readonly revoked: ReadonlyArray<string> };
      throw toError(status, data, secrets);
    },
    readLeaf: async (handle, session) => {
      const { status, data } = await requestJson("POST", "/v1/mandates/leaf", { handle, session }, undefined, [handle]);
      if (status >= 200 && status < 300) return data;
      throw toError(status, data, [handle]);
    },
  };
}
