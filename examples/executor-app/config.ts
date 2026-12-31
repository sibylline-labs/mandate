/**
 * Runtime configuration, optional Executor app-account provider, and SQLite
 * persistence helpers for the Mandate Executor demo app.
 */

import {
  defineProvider,
  object,
  plain,
  secrets,
  string,
  type AccountOf,
  type MutationContext,
  type QueryContext,
  type SqlReader,
  type SqlTransaction,
} from "apps";
import type { P256PublicJwk, RootKeyPolicy } from "@sibylline-labs/mandate";

export interface MandateDemoAppConfig {
  readonly authorityUrl?: string | null;
  readonly expectedRpId?: string;
  readonly expectedOrigin?: string | null;
  readonly allowInsecureHttp?: boolean;
  readonly defaultSession?: string;
  readonly signUrlTemplate?: string | null;
}

export interface ResolvedDemoAppConfig {
  authorityUrl: string | null;
  expectedRpId: string;
  expectedOrigin: string | null;
  allowInsecureHttp: boolean;
  defaultSession: string;
  signUrlTemplate: string | null;
  /** JSON list of passkey public JWKs from the linked account, or `null` in the unlinked demo. Never set by a tool call. */
  enrolledRootKeys: string | null;
  updatedAt: number;
}

/** Enrol nobody: what a linked account means until it names its passkeys. */
const NO_ENROLLED_KEYS = "[]";

export const DEFAULT_DEMO_CONFIG: MandateDemoAppConfig = {
  authorityUrl: null,
  expectedRpId: "localhost",
  expectedOrigin: null,
  allowInsecureHttp: false,
  defaultSession: "executor:mandate-demo",
  signUrlTemplate: null,
};

export const mandateAuthorityProvider = defineProvider({
  name: "Mandate Authority",
  auth: {
    config: secrets({
      label: "Mandate Relying Party & Authority",
      guide:
        "Configure durable Mandate verifier settings across cold isolates. Leave unlinked to run the zero-account localhost demo.",
      fields: object({
        expectedRpId: plain(
          string({
            minLength: 1,
            title: "Expected RP ID",
            description:
              "WebAuthn relying party domain used to verify offline Mandate passkey assertions (for example, app.example.com).",
          }),
        ),
        expectedOrigin: plain(
          string({
            title: "Expected Origin",
            description:
              "Optional exact WebAuthn origin (for example, `https://app.example.com`). Leave blank to derive the HTTPS origin from Expected RP ID.",
          }).optional(),
        ),
        enrolledRootKeys: plain(
          string({
            title: "Enrolled Passkeys (JSON)",
            description:
              "JSON list of the P-256 public JWKs allowed to sign offline Mandates. While it is blank, every offline Mandate is refused.",
          }).optional(),
        ),
        authorityUrl: plain(
          string({
            title: "Authority URL",
            description:
              "Optional online Mandate Authority base URL for Tier 2 handle verification and sign_url requests.",
          }).optional(),
        ),
        signUrlTemplate: plain(
          string({
            title: "Sign URL Template",
            description:
              "Optional signing page used when no online Authority issues a sign_url. Include {scope}, which is replaced with the URL-encoded scope (for example, `https://<mandate-pay-app>.<org>.executor.website/?scope={scope}`).",
          }).optional(),
        ),
      }),
    }),
  },
});

export const mandateAppRequirements = {
  app: {
    accounts: {
      mandateAuthority: mandateAuthorityProvider.many(),
    },
  },
} as const;

export type MandateAppQueryContext = QueryContext<typeof mandateAppRequirements>;
export type MandateAppMutationContext = MutationContext<typeof mandateAppRequirements>;
export type MandateAuthorityAccount = AccountOf<typeof mandateAuthorityProvider>;

export function resolveDemoConfig(input: MandateDemoAppConfig = {}): ResolvedDemoAppConfig {
  return {
    authorityUrl: input.authorityUrl ?? DEFAULT_DEMO_CONFIG.authorityUrl ?? null,
    expectedRpId: input.expectedRpId ?? DEFAULT_DEMO_CONFIG.expectedRpId ?? "localhost",
    expectedOrigin: input.expectedOrigin ?? DEFAULT_DEMO_CONFIG.expectedOrigin ?? null,
    allowInsecureHttp: input.allowInsecureHttp ?? DEFAULT_DEMO_CONFIG.allowInsecureHttp ?? false,
    defaultSession: input.defaultSession ?? DEFAULT_DEMO_CONFIG.defaultSession ?? "executor:mandate-demo",
    signUrlTemplate: input.signUrlTemplate ?? DEFAULT_DEMO_CONFIG.signUrlTemplate ?? null,
    enrolledRootKeys: null,
    updatedAt: 0,
  };
}

/** The enrolled passkeys always come from the linked account, so `mandate.configure` cannot enrol one. */
export function withAccountKeys(
  cfg: ResolvedDemoAppConfig,
  accounts: readonly MandateAuthorityAccount[],
): ResolvedDemoAppConfig {
  const linked = accounts[0];
  return {
    ...cfg,
    enrolledRootKeys: linked === undefined ? null : (normalizeOptionalString(linked.fields.enrolledRootKeys) ?? NO_ENROLLED_KEYS),
  };
}

/**
 * Whose passkeys may sign a mandate root. The unlinked demo has no enrolment step: the visitor makes a passkey
 * in the browser and approves demo refunds with it, so it accepts any passkey. A linked account must name its keys.
 */
export function rootKeyPolicy(cfg: ResolvedDemoAppConfig): RootKeyPolicy {
  if (cfg.enrolledRootKeys === null) return { allowUnenrolledRoot: true };
  let keys: unknown;
  try {
    keys = JSON.parse(cfg.enrolledRootKeys);
  } catch {
    keys = [];
  }
  return { enrolledRootKeys: keys as ReadonlyArray<P256PublicJwk> };
}

function normalizeOptionalString(value: string | null | undefined): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export function extractAccountConfig(
  accounts: readonly MandateAuthorityAccount[],
): MandateDemoAppConfig | null {
  const linked = accounts[0];
  if (linked === undefined) return null;
  const rpId = normalizeOptionalString(linked.fields.expectedRpId);
  return {
    ...(rpId !== null ? { expectedRpId: rpId } : {}),
    expectedOrigin: normalizeOptionalString(linked.fields.expectedOrigin),
    authorityUrl: normalizeOptionalString(linked.fields.authorityUrl),
    signUrlTemplate: normalizeOptionalString(linked.fields.signUrlTemplate),
  };
}

export function resolveAccountFallbackConfig(
  baseConfig: ResolvedDemoAppConfig,
  accounts: readonly MandateAuthorityAccount[],
): ResolvedDemoAppConfig {
  const accountPatch = extractAccountConfig(accounts);
  if (accountPatch === null) return baseConfig;
  return {
    ...withAccountKeys(baseConfig, accounts),
    ...(accountPatch.expectedRpId ? { expectedRpId: accountPatch.expectedRpId } : {}),
    expectedOrigin: accountPatch.expectedOrigin ?? null,
    authorityUrl: accountPatch.authorityUrl ?? null,
    signUrlTemplate: accountPatch.signUrlTemplate ?? null,
  };
}

export function configsEqual(a: ResolvedDemoAppConfig, b: ResolvedDemoAppConfig): boolean {
  return (
    a.authorityUrl === b.authorityUrl &&
    a.expectedRpId === b.expectedRpId &&
    a.expectedOrigin === b.expectedOrigin &&
    a.allowInsecureHttp === b.allowInsecureHttp &&
    a.defaultSession === b.defaultSession &&
    a.signUrlTemplate === b.signUrlTemplate &&
    a.enrolledRootKeys === b.enrolledRootKeys
  );
}

interface MandateConfigRow {
  [key: string]: string | number | null | ArrayBuffer;
  authority_url: string | null;
  expected_rp_id: string;
  expected_origin: string | null;
  allow_insecure_http: number;
  default_session: string;
  sign_url_template: string | null;
  updated_at: number;
}

export function readPersistedConfig(
  sql: SqlReader,
  accounts: readonly MandateAuthorityAccount[],
): ResolvedDemoAppConfig | null {
  const row = sql
    .exec<MandateConfigRow>(
      `SELECT authority_url, expected_rp_id, expected_origin, allow_insecure_http, default_session, sign_url_template, updated_at
       FROM mandate_config
       WHERE id = 1`,
    )
    .toArray()[0];
  if (row === undefined) return null;
  const persisted: ResolvedDemoAppConfig = {
    authorityUrl: row.authority_url,
    expectedRpId: row.expected_rp_id,
    expectedOrigin: row.expected_origin,
    allowInsecureHttp: row.allow_insecure_http !== 0,
    defaultSession: row.default_session,
    signUrlTemplate: row.sign_url_template,
    enrolledRootKeys: NO_ENROLLED_KEYS,
    updatedAt: row.updated_at,
  };
  return withAccountKeys(persisted, accounts);
}

export function writePersistedConfig(tx: SqlTransaction, cfg: ResolvedDemoAppConfig): void {
  tx.exec(
    `INSERT INTO mandate_config (id, authority_url, expected_rp_id, expected_origin, allow_insecure_http, default_session, sign_url_template, updated_at)
     VALUES (1, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       authority_url = excluded.authority_url,
       expected_rp_id = excluded.expected_rp_id,
       expected_origin = excluded.expected_origin,
       allow_insecure_http = excluded.allow_insecure_http,
       default_session = excluded.default_session,
       sign_url_template = excluded.sign_url_template,
       updated_at = excluded.updated_at`,
    cfg.authorityUrl,
    cfg.expectedRpId,
    cfg.expectedOrigin,
    cfg.allowInsecureHttp ? 1 : 0,
    cfg.defaultSession,
    cfg.signUrlTemplate,
    cfg.updatedAt,
  );
}

export function toConfigRecord(cfg: ResolvedDemoAppConfig) {
  return {
    ...(cfg.authorityUrl ? { authorityUrl: cfg.authorityUrl } : {}),
    expectedRpId: cfg.expectedRpId,
    ...(cfg.expectedOrigin ? { expectedOrigin: cfg.expectedOrigin } : {}),
    allowInsecureHttp: cfg.allowInsecureHttp,
    defaultSession: cfg.defaultSession,
    ...(cfg.signUrlTemplate ? { signUrlTemplate: cfg.signUrlTemplate } : {}),
    updatedAt: cfg.updatedAt,
  };
}
