/**
 * Runtime verifier state, bounded decision ring buffer, and offline proof inspection
 * helpers for the Mandate Executor demo app.
 */

import type { SqlReader } from "apps";
import {
  describeMandateScope,
  MANDATE_OFFLINE_PROOF_VERSION,
  redactSecrets,
  verifyOfflineProof,
  type MandateOfflineProof,
} from "@sibylline-labs/mandate";
import {
  createMandateVerifier,
  type MandateApprovalDecisionEvent,
  type MandateVerifier,
} from "@sibylline-labs/mandate-executor";
import {
  configsEqual,
  readPersistedConfig,
  resolveAccountFallbackConfig,
  resolveDemoConfig,
  rootKeyPolicy,
  type MandateAuthorityAccount,
  type MandateDemoAppConfig,
  type ResolvedDemoAppConfig,
} from "./config.js";
import { DEMO_MANDATE_REGISTRY } from "./scopes.js";

const MAX_RING_DECISIONS = 100;

export interface RingDecisionEntry {
  readonly id: string;
  readonly toolName: string;
  readonly decision: string;
  readonly tier?: string;
  readonly code?: string;
  readonly scope?: string;
  readonly description?: string;
  readonly signUrl?: string;
  readonly requestId?: string;
  readonly detail: string;
  readonly createdAt: number;
}

export interface DemoRuntimeState {
  config: ResolvedDemoAppConfig;
  readonly ringDecisions: Array<RingDecisionEntry>;
  readonly verifier: MandateVerifier;
  readonly recordApprovalDecision: (event: MandateApprovalDecisionEvent) => void;
  readonly syncConfig: (next: ResolvedDemoAppConfig) => ResolvedDemoAppConfig;
  readonly updateConfig: (next: Partial<ResolvedDemoAppConfig>) => ResolvedDemoAppConfig;
  readonly lastGrantMeta: (toolName: string) => { readonly tier: string; readonly chainDigest?: string };
}

function buildVerifierFromConfig(cfg: ResolvedDemoAppConfig): MandateVerifier {
  return createMandateVerifier({
    registry: DEMO_MANDATE_REGISTRY,
    offline: {
      expectedRpId: cfg.expectedRpId,
      ...(cfg.expectedOrigin ? { expectedOrigin: cfg.expectedOrigin } : {}),
      ...rootKeyPolicy(cfg),
    },
    ...(cfg.authorityUrl
      ? {
          online: {
            client: {
              baseUrl: cfg.authorityUrl,
              allowInsecureHttp: cfg.allowInsecureHttp,
            },
            defaultSession: cfg.defaultSession,
            requestOnDenied: true,
          },
        }
      : {}),
    ...(cfg.signUrlTemplate
      ? {
          signUrl: ({ scope }) => cfg.signUrlTemplate!.replace("{scope}", encodeURIComponent(scope)),
        }
      : {}),
  });
}

export function createDemoRuntimeState(initial?: MandateDemoAppConfig): DemoRuntimeState {
  let config = resolveDemoConfig(initial);
  let activeVerifier = buildVerifierFromConfig(config);
  const ringDecisions: Array<RingDecisionEntry> = [];
  const lastGrants = new Map<string, { readonly tier: string; readonly chainDigest?: string }>();

  return {
    get config() {
      return config;
    },
    set config(next: ResolvedDemoAppConfig) {
      config = next;
    },
    ringDecisions,
    verifier: {
      verify: (req) => activeVerifier.verify(req),
      requestMandate: (scope, opts) => activeVerifier.requestMandate(scope, opts),
    },
    syncConfig(next) {
      const changed = !configsEqual(config, next);
      config = next;
      if (changed) activeVerifier = buildVerifierFromConfig(config);
      return config;
    },
    updateConfig(patch) {
      const next: ResolvedDemoAppConfig = {
        ...config,
        ...patch,
        updatedAt: patch.updatedAt ?? Math.floor(Date.now() / 1000),
      };
      const changed = !configsEqual(config, next);
      config = next;
      if (changed) activeVerifier = buildVerifierFromConfig(config);
      return config;
    },
    recordApprovalDecision(event) {
      const now = Math.floor(Date.now() / 1000);
      if (event.result?.ok) {
        lastGrants.set(event.toolName, {
          tier: event.result.grant.tier,
          ...(event.result.grant.chainDigest ? { chainDigest: event.result.grant.chainDigest } : {}),
        });
      }
      const entry: RingDecisionEntry = event.result === null
        ? {
            id: `dec_${crypto.randomUUID()}`,
            toolName: event.toolName,
            decision: event.decision,
            detail: "Unmapped read/utility tool allowed",
            createdAt: now,
          }
        : event.result.ok
          ? {
              id: `dec_${crypto.randomUUID()}`,
              toolName: event.toolName,
              decision: event.decision,
              tier: event.result.grant.tier,
              scope: event.result.grant.scope,
              ...(safeDescribe(event.result.grant.scope) ? { description: safeDescribe(event.result.grant.scope) } : {}),
              detail: `Granted via ${event.result.grant.tier} Mandate`,
              createdAt: now,
            }
          : {
              id: `dec_${crypto.randomUUID()}`,
              toolName: event.toolName,
              decision: event.decision,
              code: event.result.code,
              ...(event.result.required.scope ? { scope: event.result.required.scope } : {}),
              ...(event.result.required.description ? { description: event.result.required.description } : {}),
              ...(event.result.required.sign_url ? { signUrl: event.result.required.sign_url } : {}),
              ...(event.result.required.request_id ? { requestId: event.result.required.request_id } : {}),
              detail: redactSecrets(event.result.detail),
              createdAt: now,
            };
      ringDecisions.unshift(entry);
      if (ringDecisions.length > MAX_RING_DECISIONS) ringDecisions.length = MAX_RING_DECISIONS;
    },
    lastGrantMeta(toolName) {
      return lastGrants.get(toolName) ?? { tier: "offline" };
    },
  };
}

export function hydrateRuntimeConfig(
  sql: SqlReader,
  accounts: readonly MandateAuthorityAccount[],
  baseConfig: ResolvedDemoAppConfig,
  runtime: DemoRuntimeState,
): ResolvedDemoAppConfig {
  const resolved = readPersistedConfig(sql, accounts) ?? resolveAccountFallbackConfig(baseConfig, accounts);
  return runtime.syncConfig(resolved);
}

export function safeDescribe(scope: string): string | undefined {
  try {
    return describeMandateScope(scope, DEMO_MANDATE_REGISTRY) ?? undefined;
  } catch {
    return undefined;
  }
}

export function inspectProofJson(proofJson: string): {
  readonly validShape: boolean;
  readonly error?: string;
  readonly rpId?: string;
  readonly principal?: string;
  readonly exp?: number;
  readonly maxDepth?: number;
  readonly maxUses?: number;
  readonly linkCount: number;
  readonly scopes: ReadonlyArray<{ readonly scope: string; readonly description?: string }>;
} {
  let parsed: unknown;
  try {
    parsed = JSON.parse(proofJson);
  } catch {
    return { validShape: false, error: "Invalid JSON document", linkCount: 0, scopes: [] };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { validShape: false, error: "Proof must be a JSON object", linkCount: 0, scopes: [] };
  }
  const obj = parsed as Partial<MandateOfflineProof>;
  if (obj.version !== MANDATE_OFFLINE_PROOF_VERSION || typeof obj.root !== "object" || obj.root === null) {
    return { validShape: false, error: `Unsupported version (expected ${MANDATE_OFFLINE_PROOF_VERSION})`, linkCount: 0, scopes: [] };
  }
  const req = obj.root.request;
  const links = Array.isArray(obj.links) ? obj.links : [];
  const rawScopes = Array.isArray(req?.scopes) ? req.scopes : [];
  const principal = req?.principal?._tag === "member" ? `member:${req.principal.member_id}` : undefined;

  return {
    validShape: true,
    ...(typeof obj.root.webauthn?.rpId === "string" ? { rpId: obj.root.webauthn.rpId } : {}),
    ...(principal ? { principal } : {}),
    ...(typeof req?.exp === "number" ? { exp: req.exp } : {}),
    ...(typeof req?.max_depth === "number" ? { maxDepth: req.max_depth } : {}),
    ...(typeof req?.max_uses === "number" ? { maxUses: req.max_uses } : {}),
    linkCount: links.length,
    scopes: rawScopes.map((scope) => {
      const description = safeDescribe(scope);
      return { scope, ...(description ? { description } : {}) };
    }),
  };
}

export async function dryRunVerifyProof(
  proofJson: string,
  requiredScope: string | undefined,
  cfg: ResolvedDemoAppConfig,
) {
  let parsed: unknown;
  try {
    parsed = JSON.parse(proofJson);
  } catch {
    return { ok: false, code: "invalid_format", detail: "Proof is not valid JSON" };
  }
  const res = await verifyOfflineProof(parsed, {
    registry: DEMO_MANDATE_REGISTRY,
    expectedRpId: cfg.expectedRpId,
    ...(cfg.expectedOrigin ? { expectedOrigin: cfg.expectedOrigin } : {}),
    ...(requiredScope ? { requiredScope } : {}),
    ...rootKeyPolicy(cfg),
  });
  if (!res.ok) {
    return {
      ok: false,
      code: res.code,
      detail: redactSecrets(res.detail),
      ...(requiredScope && safeDescribe(requiredScope) ? { description: safeDescribe(requiredScope) } : {}),
    };
  }
  const desc = res.coveredBy ? safeDescribe(res.coveredBy) : undefined;
  return {
    ok: true,
    detail: "Cryptographic Mandate verified",
    ...(res.coveredBy ? { coveredBy: res.coveredBy } : {}),
    rootDigest: res.rootDigest,
    chainDigest: res.chainDigest,
    leafMaxUses: res.leaf.max_uses,
    ...(desc ? { description: desc } : {}),
  };
}
