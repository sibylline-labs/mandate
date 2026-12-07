/**
 * Bearer-credential detection and redaction for safe error rendering.
 *
 * Exact caller-provided secrets are scrubbed before pattern scrubbing so
 * opaque credentials are never echoed into logs, stderr, or receipts.
 */

export const MANDATE_HANDLE_PREFIX = "mnd_";
export const MANDATE_CLAIM_TOKEN_PREFIX = "mct_";

const BEARER_PATTERN = /\b(?:mnd_[0-9A-HJKMNP-TV-Z]{26}_[A-Za-z0-9_-]{43}|mct_[A-Za-z0-9_-]{43})\b/gi;

/**
 * Return `true` when `value` contains either Mandate bearer prefix in any case.
 * Scope values, stamps, and sign URLs reject inputs matching this check.
 */
export function holdsMandateBearer(value: string): boolean {
  const lower = value.toLowerCase();
  return lower.includes(MANDATE_HANDLE_PREFIX) || lower.includes(MANDATE_CLAIM_TOKEN_PREFIX);
}

/**
 * Redact exact secrets first, then pattern-scrub any remaining `mnd_` or `mct_` tokens.
 */
export function redactSecrets(text: string, exactSecrets: ReadonlyArray<string> = []): string {
  let out = text;
  for (const secret of exactSecrets) {
    if (secret.length > 0) {
      out = out.split(secret).join("[REDACTED]");
    }
  }
  return out.replace(BEARER_PATTERN, "[REDACTED]");
}
