/**
 * Validates the Worker's bindings on every request. Anything missing, malformed or reused
 * throws, and the Worker answers 503 rather than serving with a weakened configuration.
 */

import {
  base64UrlDecode,
  canonicalJson,
  isUlid,
  normalizeP256PrivateJwk,
  sha256Base64Url,
  utf8Decode,
  type MandateJwks,
  type P256PrivateJwk,
} from "@sibylline-labs/mandate";

/** The plain string bindings declared in `alchemy.run.ts`. */
export interface AuthoritySecrets {
  readonly MANDATE_ORG_ID: string;
  readonly MANDATE_SIGNING_KEY: string;
  readonly MANDATE_ADMIN_TOKEN: string;
  readonly MANDATE_AGENT_TOKEN: string;
}

export interface AuthorityConfig {
  readonly orgUlid: string;
  readonly signingJwk: P256PrivateJwk;
  readonly kid: string;
  readonly adminToken: string;
  readonly agentToken: string;
}

const TOKEN_RE = /^[A-Za-z0-9_-]{32,256}$/;

/** Names the bad binding and never its value. */
export class ConfigError extends Error {
  constructor(binding: keyof AuthoritySecrets, problem: string) {
    super(`${binding} ${problem}`);
    this.name = "ConfigError";
  }
}

function parseSigningKey(raw: unknown): P256PrivateJwk | null {
  const bytes = typeof raw === "string" ? base64UrlDecode(raw) : null;
  const text = bytes === null ? null : utf8Decode(bytes);
  if (text === null) return null;
  try {
    return normalizeP256PrivateJwk(JSON.parse(text));
  } catch {
    return null;
  }
}

export async function loadConfig(env: AuthoritySecrets): Promise<AuthorityConfig> {
  const orgUlid = String(env.MANDATE_ORG_ID).replace(/^org_/, "");
  if (!isUlid(orgUlid)) throw new ConfigError("MANDATE_ORG_ID", "must be org_<ULID>");
  const signingJwk = parseSigningKey(env.MANDATE_SIGNING_KEY);
  if (signingJwk === null) throw new ConfigError("MANDATE_SIGNING_KEY", "must be a base64url P-256 private JWK");
  const { MANDATE_ADMIN_TOKEN: adminToken, MANDATE_AGENT_TOKEN: agentToken } = env;
  if (!TOKEN_RE.test(adminToken)) throw new ConfigError("MANDATE_ADMIN_TOKEN", "must be 32 to 256 base64url characters");
  if (!TOKEN_RE.test(agentToken)) throw new ConfigError("MANDATE_AGENT_TOKEN", "must be 32 to 256 base64url characters");
  if (adminToken === agentToken) throw new ConfigError("MANDATE_AGENT_TOKEN", "must differ from MANDATE_ADMIN_TOKEN");

  // RFC 7638 thumbprint, so a rotated key always gets a new kid.
  const { crv, kty, x, y } = signingJwk;
  const kid = await sha256Base64Url(canonicalJson({ crv, kty, x, y }));
  return { orgUlid, signingJwk, kid, adminToken, agentToken };
}

/** The public key set. Built field by field so the private scalar cannot leak into it. */
export function publicJwks({ signingJwk: { kty, crv, x, y }, kid }: AuthorityConfig): MandateJwks {
  return { keys: [{ kty, crv, x, y, kid, alg: "ES256", use: "sig" }] };
}
