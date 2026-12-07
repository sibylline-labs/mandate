/**
 * Bearer handles (`mnd_<orgUlid>_<secret>`) and one-time claim tokens (`mct_<secret>`).
 *
 * Neither bearer is ever echoed into an error message: malformed input returns `null`.
 */

import { sha256Hex } from "../crypto/index.js";
import { base64UrlEncode, ULID_PATTERN_SOURCE } from "../encoding/index.js";
import {
  holdsMandateBearer,
  MANDATE_CLAIM_TOKEN_PREFIX,
  MANDATE_HANDLE_PREFIX,
} from "../errors/index.js";

export { holdsMandateBearer, MANDATE_CLAIM_TOKEN_PREFIX, MANDATE_HANDLE_PREFIX };

/** Lowercase HTTP header name carrying a one-time `mct_` claim token. */
export const MANDATE_CLAIM_TOKEN_HEADER = "mandate-claim-token";

const SECRET_SOURCE = "[A-Za-z0-9_-]{43}";
const ULID_RE = new RegExp(`^${ULID_PATTERN_SOURCE}$`);
const SECRET_RE = new RegExp(`^${SECRET_SOURCE}$`);
const HANDLE_RE = new RegExp(`^${MANDATE_HANDLE_PREFIX}(${ULID_PATTERN_SOURCE})_(${SECRET_SOURCE})$`);
const CLAIM_TOKEN_RE = new RegExp(`^${MANDATE_CLAIM_TOKEN_PREFIX}${SECRET_SOURCE}$`);

export interface ParsedMandateHandle {
  readonly orgId: string;
  readonly secret: string;
}

export interface PresentedMandateHandle {
  readonly claimedOrgId: string;
  readonly handleHash: string;
}

/** Return `true` when `raw` matches `mnd_<26-char-ULID>_<43-char-base64url>`. */
export function isMandateHandle(raw: unknown): raw is string {
  return typeof raw === "string" && HANDLE_RE.test(raw);
}

/** Return `true` when `raw` matches `mct_<43-char-base64url>`. */
export function isMandateClaimToken(raw: unknown): raw is string {
  return typeof raw === "string" && CLAIM_TOKEN_RE.test(raw);
}

/** Assemble a `mnd_` bearer handle from validated parts. */
export function formatMandateHandle(orgUlid: string, secret: string): string {
  if (!ULID_RE.test(orgUlid)) throw new TypeError("formatMandateHandle: org is not a ULID");
  if (!SECRET_RE.test(secret)) throw new TypeError("formatMandateHandle: secret is not 43 base64url characters");
  return `${MANDATE_HANDLE_PREFIX}${orgUlid}_${secret}`;
}

/** Parse a `mnd_` handle into its claimed org ULID and secret, or `null`. */
export function parseMandateHandle(raw: unknown): ParsedMandateHandle | null {
  if (typeof raw !== "string") return null;
  const match = HANDLE_RE.exec(raw);
  if (match === null) return null;
  return { orgId: match[1]!, secret: match[2]! };
}

/** Generate a fresh 256-bit secret encoded as 43 unpadded base64url characters. */
export function generateMandateHandleSecret(): string {
  return base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
}

/** Lowercase hex SHA-256 of a full `mnd_` handle string. */
export function hashMandateHandle(handle: string): Promise<string> {
  return sha256Hex(handle);
}

/** Parse and hash a `mnd_` handle, returning `{ claimedOrgId, handleHash }` or `null`. */
export async function presentMandateHandle(raw: unknown): Promise<PresentedMandateHandle | null> {
  const parsed = parseMandateHandle(raw);
  if (parsed === null) return null;
  return { claimedOrgId: parsed.orgId, handleHash: await sha256Hex(raw as string) };
}

/** Generate a fresh `mct_` one-time claim token. */
export function generateMandateClaimToken(): string {
  return `${MANDATE_CLAIM_TOKEN_PREFIX}${generateMandateHandleSecret()}`;
}

/** Lowercase hex SHA-256 of a valid `mct_` claim token, or `null` when malformed. */
export async function hashMandateClaimToken(raw: unknown): Promise<string | null> {
  if (!isMandateClaimToken(raw)) return null;
  return sha256Hex(raw);
}
