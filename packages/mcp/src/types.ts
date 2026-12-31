/**
 * Wire types, configuration contracts, and closed denial codes for `@sibylline-labs/mandate-mcp`.
 * Every code declared in `MCP_DENIAL_CODES` is documented in `docs/ERRORS.md`.
 */

import type {
  AuthorityClientOptions,
  MandateAuthorityClient,
  MandateJwks,
  MandateRefOracle,
  MandateRefusalCode,
  MandateRegistry,
  MandateRequestCreate,
  MandateRequestCreated,
  MandateStamp,
  MandateStampRefusal,
  MandateUseRequest,
  MandateUseResult,
  OfflineErrorCode,
  VerifyOfflineProofOptions,
} from "@sibylline-labs/mandate";
import type { EnrolledRootKeys } from "./root-keys.js";

export const MCP_DENIAL_CODES = [
  "missing_mandate",
  "invalid_credential",
  "scope_mapping_failed",
  "authority_error",
  "offline_use_capacity",
  "root_key_not_enrolled",
] as const;

export type McpOwnDenialCode = (typeof MCP_DENIAL_CODES)[number];

export type McpMandateDenialCode =
  | McpOwnDenialCode
  | OfflineErrorCode
  | MandateRefusalCode
  | MandateStampRefusal;

export type JsonRpcId = string | number | null;

export interface JsonRpcRequest {
  readonly jsonrpc: "2.0";
  readonly id?: JsonRpcId;
  readonly method: string;
  readonly params?: unknown;
}

export interface JsonRpcErrorObject {
  readonly code: number;
  readonly message: string;
  readonly data?: unknown;
}

export interface JsonRpcResponse {
  readonly jsonrpc: "2.0";
  readonly id: JsonRpcId;
  readonly result?: unknown;
  readonly error?: JsonRpcErrorObject;
}

export interface McpToolCallParams {
  readonly name: string;
  readonly arguments?: Record<string, unknown>;
  readonly _meta?: Record<string, unknown>;
}

export interface McpToolCallResult {
  readonly content: ReadonlyArray<Record<string, unknown>>;
  readonly structuredContent?: Record<string, unknown>;
  readonly isError?: boolean;
  readonly _meta?: Record<string, unknown>;
}

export type McpHeaders =
  | Headers
  | Readonly<Record<string, string | ReadonlyArray<string> | undefined>>;

export interface McpRequestContext {
  readonly headers?: McpHeaders;
  readonly sessionId?: string;
  readonly signal?: AbortSignal;
  readonly meta?: Record<string, unknown>;
}

export type McpScopeMapper = (
  toolName: string,
  args: Record<string, unknown>,
  context: McpRequestContext,
) => string | null | Promise<string | null>;

export type ParsedMcpCredential =
  | { readonly kind: "offline"; readonly proof: unknown }
  | { readonly kind: "online"; readonly handle: string; readonly session?: string };

export interface ExtractedMcpCredential {
  readonly credential: ParsedMcpCredential | null;
  readonly present: boolean;
  readonly rawSecrets: ReadonlyArray<string>;
}

/** Structural interface accepted from either `createAuthorityClient` or `createMemoryAuthority`. */
export interface MandateAuthorityLike {
  readonly use: (body: MandateUseRequest) => Promise<MandateUseResult>;
  readonly createRequest?: (body: MandateRequestCreate) => Promise<MandateRequestCreated>;
  readonly jwks?: () => Promise<MandateJwks>;
}

export interface McpOnlineStampVerifyOptions {
  readonly enabled?: boolean;
  readonly expectedOrgId?: string;
  readonly expectedIssuer?: string;
  readonly jwks?: MandateJwks;
}

export interface McpOnlineRequestDefaults {
  readonly exp_seconds?: number;
  readonly max_depth?: number;
  readonly max_uses?: number;
  readonly ttl_seconds?: number;
}

export interface McpOnlineOptions {
  readonly authority?: MandateAuthorityLike | MandateAuthorityClient;
  readonly client?: AuthorityClientOptions;
  readonly defaultSession?: string;
  readonly verifyStamp?: McpOnlineStampVerifyOptions;
  readonly requestOnDenied?: boolean;
  readonly requestDefaults?: McpOnlineRequestDefaults;
  readonly onRequestCreated?: (
    created: MandateRequestCreated,
    context: { readonly toolName: string; readonly scope: string },
  ) => void | Promise<void>;
}

export interface McpOfflineOptions extends Omit<VerifyOfflineProofOptions, "requiredScope"> {
  readonly enabled?: boolean;
  /**
   * Passkeys allowed to sign a mandate root. Any other root is refused with `root_key_not_enrolled` and charges no use.
   * When unset, a root signed by ANY passkey is accepted, so anyone who can call a tool can grant themselves any scope.
   */
  readonly enrolledRootKeys?: EnrolledRootKeys;
  /** Charge each call to the `max_uses` of every hop in its chain, within this verifier instance (default true). */
  readonly enforceLocalMaxUses?: boolean;
  /**
   * Most hop counters to hold at once (default 10,000). Expired counters are dropped when it is reached;
   * if none are, new mandates are refused with `offline_use_capacity` until some expire.
   */
  readonly maxLocalUseEntries?: number;
}

export interface McpMandateRequiredPayload {
  readonly error: "mandate_required";
  readonly code: McpMandateDenialCode;
  readonly tool: string;
  readonly scope: string | null;
  readonly description: string | null;
  readonly detail: string;
  readonly sign_url: string | null;
  readonly request_id: string | null;
  readonly expires_at: number | null;
}

export interface McpMandateGrant {
  readonly tier: "offline" | "online" | "unmapped";
  readonly tool: string;
  readonly scope: string | null;
  readonly coveredBy: string | null;
  readonly rootDigest?: string;
  readonly chainDigest?: string;
  readonly useId?: string;
  readonly mandateId?: string;
  readonly stamp?: MandateStamp;
}

export type McpVerifyResult =
  | { readonly ok: true; readonly grant: McpMandateGrant }
  | {
      readonly ok: false;
      readonly code: McpMandateDenialCode;
      readonly detail: string;
      readonly tamper: boolean;
      readonly required: McpMandateRequiredPayload;
    };

export type SignUrlBuilder =
  | string
  | ((info: {
      readonly toolName: string;
      readonly scope: string;
      readonly code: McpMandateDenialCode;
    }) => string | null | Promise<string | null>);

export interface McpMandateOptions {
  readonly scopeMapper: McpScopeMapper;
  readonly offline?: McpOfflineOptions;
  readonly online?: McpOnlineOptions;
  readonly signUrl?: SignUrlBuilder;
  readonly registry?: MandateRegistry;
  readonly refContains?: MandateRefOracle;
  readonly now?: () => number;
  /** Allow reading `params.arguments._mandate` when `_meta.mandate` and headers are absent (default false). */
  readonly allowArgumentFallback?: boolean;
  readonly responseMode?: "tool_error" | "jsonrpc_error";
  readonly jsonRpcErrorCode?: number;
  /** Strip `X-Mandate*` headers before forwarding upstream in `wrapFetchHandler` (default true). */
  readonly stripMandateHeaders?: boolean;
  readonly onDecision?: (result: McpVerifyResult) => void | Promise<void>;
}
