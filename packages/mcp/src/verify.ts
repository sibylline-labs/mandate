/**
 * Core Tier 1 (offline WebCrypto) + Tier 2 (online Authority + JWKS + sign_url) verifier
 * for `@sibylline-labs/mandate-mcp`.
 *
 * Constructors are strictly lazy (zero I/O on creation); in-process Tier 1 `max_uses`
 * checks and increments synchronously after async cryptographic checks succeed.
 */

import {
  createAuthorityClient,
  describeMandateScope,
  holdsMandateBearer,
  isMandateSignUrl,
  MANDATE_REGISTRY,
  mandateStampOf,
  redactSecrets,
  verifyMandateStamp,
  verifyOfflineProof,
  type MandateJwks,
  type MandateRegistry,
} from "@sibylline-labs/mandate";
import { extractMcpMandateCredential } from "./extract.js";
import { createOfflineUseStore, offlineHopUses } from "./offline-uses.js";
import { isRootKeyEnrolled } from "./root-keys.js";
import type {
  MandateAuthorityLike,
  McpMandateDenialCode,
  McpMandateOptions,
  McpMandateRequiredPayload,
  McpRequestContext,
  McpVerifyResult,
} from "./types.js";

const SIGN_URL_ELIGIBLE = new Set<McpMandateDenialCode>([
  "missing_mandate",
  "not_covered",
  "exhausted",
  "expired",
]);

function safeDescribeScope(scope: string | null, registry: MandateRegistry): string | null {
  if (scope === null) return null;
  try {
    return describeMandateScope(scope, registry);
  } catch {
    return null;
  }
}

export interface InternalMcpVerifier {
  readonly verifyCall: (
    toolName: string,
    args: Record<string, unknown>,
    rawParams: unknown,
    context?: McpRequestContext,
  ) => Promise<McpVerifyResult>;
}

/** Build a lazy, reusable verifier engine from `McpMandateOptions`. */
export function createInternalMcpVerifier(options: McpMandateOptions): InternalMcpVerifier {
  const registry = options.registry ?? options.offline?.registry ?? MANDATE_REGISTRY;
  const refContains = options.refContains ?? options.offline?.refContains ?? options.offline?.workRefContains;
  const offlineUses = createOfflineUseStore(options.offline?.maxLocalUseEntries);

  let cachedAuthority: MandateAuthorityLike | null = null;
  let cachedJwks: MandateJwks | null = options.online?.verifyStamp?.jwks ?? null;

  const getAuthority = (): MandateAuthorityLike | null => {
    if (options.online === undefined) return null;
    if (options.online.authority !== undefined) return options.online.authority;
    if (options.online.client !== undefined) {
      cachedAuthority ??= createAuthorityClient(options.online.client);
      return cachedAuthority;
    }
    return null;
  };

  async function resolveSignPrompt(
    toolName: string,
    scope: string | null,
    code: McpMandateDenialCode,
  ): Promise<{ readonly sign_url: string | null; readonly request_id: string | null; readonly expires_at: number | null }> {
    const empty = { sign_url: null, request_id: null, expires_at: null };
    if (scope === null || !SIGN_URL_ELIGIBLE.has(code)) return empty;
    const authority = getAuthority();
    const shouldCreate = options.online?.requestOnDenied ?? (authority?.createRequest !== undefined);
    if (authority?.createRequest !== undefined && shouldCreate) {
      try {
        const d = options.online?.requestDefaults;
        const now = options.now?.() ?? Math.floor(Date.now() / 1000);
        const created = await authority.createRequest({
          terms: { scopes: [scope], exp: now + (d?.exp_seconds ?? 3600), max_depth: d?.max_depth ?? 1, max_uses: d?.max_uses ?? 1 },
          ...(d?.ttl_seconds !== undefined ? { ttl_seconds: d.ttl_seconds } : {}),
        });
        await options.online?.onRequestCreated?.(created, { toolName, scope });
        return {
          sign_url: isMandateSignUrl(created.sign_url) ? created.sign_url : null,
          request_id: created.request_id,
          expires_at: created.expires_at,
        };
      } catch {
        // Fall through to configured signUrl builder or null.
      }
    }
    if (options.signUrl !== undefined) {
      const built = typeof options.signUrl === "function"
        ? await options.signUrl({ toolName, scope, code })
        : options.signUrl;
      if (typeof built === "string" && built.length > 0 && !holdsMandateBearer(built)) {
        return { sign_url: built, request_id: null, expires_at: null };
      }
    }
    return empty;
  }

  async function deny(
    toolName: string,
    scope: string | null,
    code: McpMandateDenialCode,
    rawDetail: string,
    tamper: boolean,
    rawSecrets: ReadonlyArray<string>,
  ): Promise<McpVerifyResult> {
    const detail = redactSecrets(rawDetail, rawSecrets);
    const prompt = tamper ? { sign_url: null, request_id: null, expires_at: null } : await resolveSignPrompt(toolName, scope, code);
    const required: McpMandateRequiredPayload = {
      error: "mandate_required",
      code,
      tool: toolName,
      scope,
      description: safeDescribeScope(scope, registry),
      detail,
      sign_url: prompt.sign_url,
      request_id: prompt.request_id,
      expires_at: prompt.expires_at,
    };
    const result: McpVerifyResult = { ok: false, code, detail, tamper, required };
    await options.onDecision?.(result);
    return result;
  }

  async function verifyOnlineStamp(
    authority: MandateAuthorityLike,
    granted: Extract<Awaited<ReturnType<MandateAuthorityLike["use"]>>, { readonly _tag: "granted" }>,
    rawSecrets: ReadonlyArray<string>,
  ): Promise<{ readonly ok: true } | { readonly ok: false; readonly code: McpMandateDenialCode; readonly detail: string }> {
    const stampCfg = options.online?.verifyStamp;
    if (!stampCfg?.enabled) return { ok: true };
    const stamp = mandateStampOf(granted);
    const checkOpts = {
      ...(stampCfg.expectedOrgId !== undefined ? { expectedOrgId: stampCfg.expectedOrgId } : {}),
      ...(stampCfg.expectedIssuer !== undefined ? { expectedIssuer: stampCfg.expectedIssuer } : {}),
    };
    if (cachedJwks === null && authority.jwks !== undefined) cachedJwks = await authority.jwks();
    let check = await verifyMandateStamp(stamp, cachedJwks, checkOpts);
    if (!check.verified && check.reason === "unknown_key" && authority.jwks !== undefined && stampCfg.jwks === undefined) {
      cachedJwks = await authority.jwks();
      check = await verifyMandateStamp(stamp, cachedJwks, checkOpts);
    }
    if (!check.verified) {
      return { ok: false, code: check.reason, detail: redactSecrets(`Mandate stamp rejected: ${check.reason}`, rawSecrets) };
    }
    return { ok: true };
  }

  return {
    verifyCall: async (toolName, args, rawParams, context) => {
      const ctx: McpRequestContext = context ?? {};
      const extracted = extractMcpMandateCredential(rawParams, ctx, { allowArgumentFallback: options.allowArgumentFallback === true });

      let requiredScope: string | null;
      try {
        requiredScope = await options.scopeMapper(toolName, args, ctx);
      } catch (err) {
        const name = err instanceof Error ? err.name : "Error";
        return deny(toolName, null, "scope_mapping_failed", `Scope mapper failed (${name})`, true, extracted.rawSecrets);
      }
      if (requiredScope === null) {
        const result: McpVerifyResult = { ok: true, grant: { tier: "unmapped", tool: toolName, scope: null, coveredBy: null } };
        await options.onDecision?.(result);
        return result;
      }
      if (typeof requiredScope !== "string" || requiredScope.length === 0 || holdsMandateBearer(requiredScope)) {
        return deny(toolName, null, "scope_mapping_failed", "Scope mapper returned an invalid scope", true, extracted.rawSecrets);
      }
      if (!extracted.present) {
        return deny(toolName, requiredScope, "missing_mandate", "A valid Mandate is required for this tool call", false, extracted.rawSecrets);
      }
      if (extracted.credential === null) {
        return deny(toolName, requiredScope, "invalid_credential", "Malformed Mandate credential in request", true, extracted.rawSecrets);
      }

      // Tier 1: Stateless offline proof verification
      if (extracted.credential.kind === "offline") {
        if (options.offline?.enabled === false) {
          return deny(toolName, requiredScope, "invalid_credential", "Offline proofs are disabled by gateway policy", true, extracted.rawSecrets);
        }
        const now = options.now?.() ?? options.offline?.now ?? Math.floor(Date.now() / 1000);
        const verified = await verifyOfflineProof(extracted.credential.proof, {
          ...options.offline,
          registry,
          ...(refContains !== undefined ? { refContains } : {}),
          now,
          requiredScope,
        });
        if (!verified.ok) {
          return deny(toolName, requiredScope, verified.code, verified.detail, !SIGN_URL_ELIGIBLE.has(verified.code), extracted.rawSecrets);
        }
        const enrolledRootKeys = options.offline?.enrolledRootKeys;
        if (enrolledRootKeys !== undefined && !(await isRootKeyEnrolled(extracted.credential.proof, enrolledRootKeys))) {
          return deny(toolName, requiredScope, "root_key_not_enrolled", "Mandate root was not signed by an enrolled passkey", true, extracted.rawSecrets);
        }
        // Hash hops first, then charge every hop or none in one synchronous step.
        if (options.offline?.enforceLocalMaxUses !== false) {
          const refusal = offlineUses.consume(await offlineHopUses(verified), now);
          if (refusal !== null) {
            return deny(toolName, requiredScope, refusal.code, refusal.detail, !SIGN_URL_ELIGIBLE.has(refusal.code), extracted.rawSecrets);
          }
        }
        const result: McpVerifyResult = {
          ok: true,
          grant: {
            tier: "offline",
            tool: toolName,
            scope: requiredScope,
            coveredBy: verified.coveredBy,
            rootDigest: verified.rootDigest,
            chainDigest: verified.chainDigest,
          },
        };
        await options.onDecision?.(result);
        return result;
      }

      // Tier 2: Stateful online Authority spend
      const authority = getAuthority();
      if (authority === null) {
        return deny(toolName, requiredScope, "authority_error", "Online Mandate Authority is not configured", true, extracted.rawSecrets);
      }
      const session = extracted.credential.session ?? ctx.sessionId ?? options.online?.defaultSession ?? "mcp:default";
      let spendResult: Awaited<ReturnType<MandateAuthorityLike["use"]>>;
      try {
        spendResult = await authority.use({ handle: extracted.credential.handle, session, scope: requiredScope });
      } catch (err) {
        const name = err instanceof Error ? err.name : "AuthorityError";
        return deny(toolName, requiredScope, "authority_error", `Online authority request failed (${name})`, true, extracted.rawSecrets);
      }
      if (typeof spendResult !== "object" || spendResult === null || spendResult._tag !== "granted") {
        const code: McpMandateDenialCode =
          typeof spendResult === "object" && spendResult !== null && spendResult._tag === "refused" && typeof spendResult.code === "string"
            ? spendResult.code
            : "authority_error";
        return deny(toolName, requiredScope, code, `Authority refused mandate spend: ${code}`, !SIGN_URL_ELIGIBLE.has(code), extracted.rawSecrets);
      }
      const stampCheck = await verifyOnlineStamp(authority, spendResult, extracted.rawSecrets);
      if (!stampCheck.ok) {
        return deny(toolName, requiredScope, stampCheck.code, stampCheck.detail, true, extracted.rawSecrets);
      }
      const result: McpVerifyResult = {
        ok: true,
        grant: {
          tier: "online",
          tool: toolName,
          scope: requiredScope,
          coveredBy: spendResult.scope,
          chainDigest: spendResult.chain_digest,
          useId: spendResult.use_id,
          mandateId: spendResult.id,
          stamp: mandateStampOf(spendResult),
        },
      };
      await options.onDecision?.(result);
      return result;
    },
  };
}
