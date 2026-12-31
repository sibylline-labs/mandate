/**
 * Types and closed denial codes for `@sibylline-labs/mandate-executor`.
 * Every code declared in `EXECUTOR_DENIAL_CODES` is documented in `docs/ERRORS.md`.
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

export const EXECUTOR_DENIAL_CODES = [
  "missing_mandate",
  "invalid_credential",
  "scope_mapping_failed",
  "authority_error",
  "offline_use_capacity",
  "root_key_not_enrolled",
] as const;

export type ExecutorOwnDenialCode = (typeof EXECUTOR_DENIAL_CODES)[number];

export type MandateDenialCode =
  | ExecutorOwnDenialCode
  | OfflineErrorCode
  | MandateRefusalCode
  | MandateStampRefusal;

/** Mirrors `ApprovalDecision` from `apps/operations/approval`. */
export type ExecutorApprovalDecision = "approved" | "denied" | "user-approval";

/** Mirrors `ApprovalContext<Input>` from `apps/operations/approval`. */
export interface ExecutorApprovalContext<Input = unknown> {
  readonly toolName: string;
  readonly toolInput: Input;
  readonly signal: AbortSignal;
}

/** Mirrors `Approval<Input>` from `apps/operations/approval`. */
export type ExecutorApproval<Input = unknown> = (
  context: ExecutorApprovalContext<Input>,
) => ExecutorApprovalDecision | Promise<ExecutorApprovalDecision>;

export type ParsedExecutorCredential =
  | { readonly kind: "offline"; readonly proof: unknown }
  | { readonly kind: "online"; readonly handle: string; readonly session?: string };

export interface ExtractedExecutorCredential {
  readonly credential: ParsedExecutorCredential | null;
  readonly present: boolean;
  readonly rawSecrets: ReadonlyArray<string>;
}

export interface ScopeMapperContext<Input = unknown> {
  readonly toolName: string;
  readonly toolInput: Input;
}

export type MandateScopeMapper<Input = unknown> = (
  context: ScopeMapperContext<Input>,
) => string | null | Promise<string | null>;

/** Structural interface satisfied by `createAuthorityClient` and `createMemoryAuthority`. */
export interface ExecutorAuthorityLike {
  readonly use: (body: MandateUseRequest) => Promise<MandateUseResult>;
  readonly createRequest?: (body: MandateRequestCreate) => Promise<MandateRequestCreated>;
  readonly jwks?: () => Promise<MandateJwks>;
}

export interface ExecutorOnlineStampOptions {
  readonly enabled?: boolean;
  readonly expectedOrgId?: string;
  readonly expectedIssuer?: string;
  readonly jwks?: MandateJwks;
}

export interface ExecutorOnlineRequestDefaults {
  readonly exp_seconds?: number;
  readonly max_depth?: number;
  readonly max_uses?: number;
  readonly ttl_seconds?: number;
}

export interface ExecutorOnlineOptions {
  readonly authority?: ExecutorAuthorityLike | MandateAuthorityClient;
  readonly client?: AuthorityClientOptions;
  readonly defaultSession?: string;
  readonly verifyStamp?: ExecutorOnlineStampOptions;
  readonly requestOnDenied?: boolean;
  readonly requestDefaults?: ExecutorOnlineRequestDefaults;
  readonly onRequestCreated?: (
    created: MandateRequestCreated,
    context: { readonly toolName: string; readonly scope: string },
  ) => void | Promise<void>;
}

export interface ExecutorOfflineOptions extends Omit<VerifyOfflineProofOptions, "requiredScope"> {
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

export type ExecutorSignUrlBuilder =
  | string
  | ((info: {
      readonly toolName: string;
      readonly scope: string;
      readonly code: MandateDenialCode;
    }) => string | null | Promise<string | null>);

export interface MandateVerifierOptions {
  readonly offline?: ExecutorOfflineOptions;
  readonly online?: ExecutorOnlineOptions;
  readonly signUrl?: ExecutorSignUrlBuilder;
  readonly registry?: MandateRegistry;
  readonly refContains?: MandateRefOracle;
  readonly now?: () => number;
}

export interface MandateSignPrompt {
  readonly sign_url: string | null;
  readonly request_id: string | null;
  readonly expires_at: number | null;
}

export interface MandateRequiredPayload {
  readonly error: "mandate_required";
  readonly code: MandateDenialCode;
  readonly tool: string;
  readonly scope: string | null;
  readonly description: string | null;
  readonly detail: string;
  readonly sign_url: string | null;
  readonly request_id: string | null;
  readonly expires_at: number | null;
}

export interface MandateGrant {
  readonly tier: "offline" | "online";
  readonly tool: string;
  readonly scope: string;
  readonly coveredBy: string | null;
  readonly rootDigest?: string;
  readonly chainDigest?: string;
  readonly useId?: string;
  readonly mandateId?: string;
  readonly stamp?: MandateStamp;
}

export type MandateVerifyResult =
  | { readonly ok: true; readonly grant: MandateGrant }
  | {
      readonly ok: false;
      readonly code: MandateDenialCode;
      readonly detail: string;
      readonly tamper: boolean;
      readonly required: MandateRequiredPayload;
    };

export interface MandateVerifyRequest {
  readonly toolName: string;
  readonly requiredScope: string;
  readonly extracted: ExtractedExecutorCredential;
  readonly session?: string;
  readonly signal?: AbortSignal;
}

export interface MandateVerifier {
  readonly verify: (request: MandateVerifyRequest) => Promise<MandateVerifyResult>;
  readonly requestMandate: (
    scope: string,
    options?: {
      readonly toolName?: string;
      readonly expSeconds?: number;
      readonly maxDepth?: number;
      readonly maxUses?: number;
      readonly ttlSeconds?: number;
    },
  ) => Promise<MandateSignPrompt>;
}

export interface MandateApprovalDecisionEvent {
  readonly toolName: string;
  readonly decision: ExecutorApprovalDecision;
  readonly scope: string | null;
  readonly result: MandateVerifyResult | null;
}

export interface MandateApprovalOptions<Input = unknown> {
  /** Input property names checked for an inline credential (default `["_mandate", "mandate"]`). */
  readonly credentialFields?: ReadonlyArray<string>;
  /** Optional custom credential extractor (e.g. reading from request context or side-channel). */
  readonly extractCredential?: (
    context: ExecutorApprovalContext<Input>,
  ) => ExtractedExecutorCredential | Promise<ExtractedExecutorCredential>;
  /** Session id for Tier 2 holder binding. */
  readonly session?: string | ((context: ExecutorApprovalContext<Input>) => string | undefined);
  /** Decision returned when `scopeMapper` returns `null` (default `"approved"`). */
  readonly unmappedDecision?: ExecutorApprovalDecision;
  /** Decision returned when authority is absent/exceeded/expired (`"denied"` by default; tampered proofs always return `"denied"`). */
  readonly onMissing?: "denied" | "user-approval";
  readonly onDecision?: (event: MandateApprovalDecisionEvent) => void | Promise<void>;
  readonly onMandateRequired?: (required: MandateRequiredPayload) => void | Promise<void>;
}

export interface WithMandateApprovalsOptions<Operation = unknown> extends MandateApprovalOptions<unknown> {
  /** Return `false` to skip attaching a Mandate policy to an operation (keeps its existing approval). */
  readonly filter?: (operation: Operation, name: string) => boolean;
}
