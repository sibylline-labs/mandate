/**
 * AgentCard v2 OAuth2 Client Credentials provider (`POST /api/v2/oauth/token`).
 *
 * Pure ES2022 + Fetch (zero Node built-ins, zero runtime deps):
 *  - Exchanges `client_id` + `client_secret` via `application/x-www-form-urlencoded`
 *  - Caches the 1-hour JWT with configurable refresh skew to respect the
 *    upstream 30 req / 5 min / IP rate limit
 *  - Deduplicates concurrent refreshes via single-flight in-memory promise
 *  - Scrubs `clientSecret` and JWT shapes from every error surface
 */

import type { AgentCardAdapterOptions, AgentCardOAuthProvider, AgentCardOAuthProviderOptions } from "./agentcard-types.js";
import { extractUpstreamError, fetchRailJson, isPlainRecord, normalizeRailBaseUrl } from "./http-util.js";
import { redactPaymentText } from "./redact.js";
import type { FetchLike, PaymentDenial } from "./types.js";

export const DEFAULT_AGENTCARD_BASE_URL = "https://api.agentcard.sh";
const DEFAULT_REFRESH_SKEW_SECONDS = 60;
const DEFAULT_EXPIRES_IN_SECONDS = 3600;

export class AgentCardOAuthError extends Error {
  readonly code: "rail_misconfigured" | "rail_error";
  readonly upstreamStatus?: number;
  readonly upstreamCode?: string | null;

  constructor(
    code: "rail_misconfigured" | "rail_error",
    message: string,
    upstreamStatus?: number,
    upstreamCode?: string | null,
  ) {
    super(message);
    this.name = "AgentCardOAuthError";
    this.code = code;
    if (upstreamStatus !== undefined) this.upstreamStatus = upstreamStatus;
    if (upstreamCode !== undefined) this.upstreamCode = upstreamCode;
  }
}

interface CachedToken {
  readonly accessToken: string;
  readonly refreshAt: number;
}

/** Create a lazy, single-flight caching OAuth2 client-credentials provider for AgentCard v2. */
export function createAgentCardOAuthProvider(options: AgentCardOAuthProviderOptions): AgentCardOAuthProvider {
  const baseUrl = normalizeRailBaseUrl(
    options.baseUrl ?? DEFAULT_AGENTCARD_BASE_URL,
    options.allowInsecureHttp === true,
    "createAgentCardOAuthProvider",
  );
  const refreshSkew = options.refreshSkewSeconds ?? DEFAULT_REFRESH_SKEW_SECONDS;
  if (!Number.isSafeInteger(refreshSkew) || refreshSkew < 0) {
    throw new TypeError("createAgentCardOAuthProvider: refreshSkewSeconds must be a non-negative integer");
  }

  const fetchFn = options.fetch ?? globalThis.fetch;
  const nowFn = options.now ?? (() => Math.floor(Date.now() / 1000));
  let cached: CachedToken | null = null;
  let inflight: Promise<string> | null = null;

  async function mintToken(): Promise<string> {
    if (
      typeof options.clientId !== "string" ||
      options.clientId.trim().length === 0 ||
      typeof options.clientSecret !== "string" ||
      options.clientSecret.trim().length === 0
    ) {
      throw new AgentCardOAuthError(
        "rail_misconfigured",
        "AgentCard OAuth clientId and clientSecret must be configured",
      );
    }

    const secrets = [options.clientSecret];
    const startedAt = nowFn();
    const form = new URLSearchParams({
      grant_type: "client_credentials",
      client_id: options.clientId,
      client_secret: options.clientSecret,
    });

    const res = await fetchRailJson(
      fetchFn,
      `${baseUrl}/api/v2/oauth/token`,
      { method: "POST", headers: {}, body: form },
      secrets,
    );
    if (!res.ok) {
      throw new AgentCardOAuthError("rail_error", redactPaymentText(res.detail, secrets), res.status);
    }
    if (!res.response.ok) {
      const err = extractUpstreamError(res.response.status, res.response.data, secrets);
      const code =
        res.response.status === 400 || res.response.status === 401 || res.response.status === 403
          ? "rail_misconfigured"
          : "rail_error";
      throw new AgentCardOAuthError(code, err.detail, res.response.status, err.upstreamCode);
    }

    const data = res.response.data;
    if (!isPlainRecord(data) || typeof data.access_token !== "string" || data.access_token.trim().length === 0) {
      throw new AgentCardOAuthError(
        "rail_error",
        "AgentCard OAuth token endpoint returned malformed token payload",
        res.response.status,
      );
    }

    const accessToken = data.access_token;
    const rawExpires = data.expires_in;
    const expiresIn =
      typeof rawExpires === "number" && Number.isFinite(rawExpires) && rawExpires > 0
        ? rawExpires
        : DEFAULT_EXPIRES_IN_SECONDS;
    const effectiveSkew = Math.min(refreshSkew, Math.floor(expiresIn / 2));
    cached = { accessToken, refreshAt: startedAt + expiresIn - effectiveSkew };
    return accessToken;
  }

  return {
    baseUrl,
    clearCache: () => {
      cached = null;
    },
    getAccessToken: async () => {
      if (cached !== null && nowFn() < cached.refreshAt) {
        return cached.accessToken;
      }
      if (inflight !== null) {
        return inflight;
      }
      inflight = mintToken().finally(() => {
        inflight = null;
      });
      return inflight;
    },
  };
}

export type AgentCardResolvedAuth =
  | { readonly ok: true; readonly headers: Record<string, string>; readonly secrets: ReadonlyArray<string> }
  | { readonly ok: false; readonly denial: PaymentDenial };

/** Build the adapter auth resolver supporting `getAccessToken`, OAuth2 client credentials, or static `accessToken`. */
export function createAgentCardAuthResolver(
  options: AgentCardAdapterOptions,
  baseUrl: string,
  fetchFn: FetchLike,
): () => Promise<AgentCardResolvedAuth> {
  const hasOAuth = options.clientId !== undefined || options.clientSecret !== undefined;
  const oauthProvider =
    options.getAccessToken === undefined && hasOAuth
      ? createAgentCardOAuthProvider({
          clientId: options.clientId ?? "",
          clientSecret: options.clientSecret ?? "",
          baseUrl,
          allowInsecureHttp: options.allowInsecureHttp,
          fetch: fetchFn,
          ...(options.now !== undefined ? { now: options.now } : {}),
          ...(options.oauthRefreshSkewSeconds !== undefined
            ? { refreshSkewSeconds: options.oauthRefreshSkewSeconds }
            : {}),
        })
      : null;
  const baseSecrets = options.clientSecret ? [options.clientSecret] : [];

  return async () => {
    let token: string | undefined = options.accessToken;
    if (options.getAccessToken !== undefined) {
      try {
        token = await options.getAccessToken();
      } catch (err) {
        const name = err instanceof Error ? err.name : "TokenProviderError";
        return {
          ok: false,
          denial: { ok: false, code: "rail_misconfigured", detail: `AgentCard access token provider failed (${name})`, tamper: false },
        };
      }
    } else if (oauthProvider !== null) {
      try {
        token = await oauthProvider.getAccessToken();
      } catch (err) {
        if (err instanceof AgentCardOAuthError) {
          return {
            ok: false,
            denial: {
              ok: false,
              code: err.code,
              detail: redactPaymentText(err.message, baseSecrets),
              tamper: false,
              ...(err.upstreamStatus !== undefined ? { upstreamStatus: err.upstreamStatus } : {}),
              ...(err.upstreamCode !== undefined ? { upstreamCode: err.upstreamCode } : {}),
            },
          };
        }
        const name = err instanceof Error ? err.name : "OAuthError";
        return {
          ok: false,
          denial: { ok: false, code: "rail_misconfigured", detail: `AgentCard OAuth provider failed (${name})`, tamper: false },
        };
      }
    }
    if (typeof token !== "string" || token.trim().length === 0) {
      return {
        ok: false,
        denial: {
          ok: false,
          code: "rail_misconfigured",
          detail: "AgentCard accessToken or clientId/clientSecret must be configured",
          tamper: false,
        },
      };
    }
    return { ok: true, headers: { Authorization: `Bearer ${token}` }, secrets: [...baseSecrets, token] };
  };
}
