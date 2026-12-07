/**
 * Credential extraction from MCP `params._meta.mandate` and HTTP `X-Mandate*` headers.
 *
 * Enforces input size bounds, distinguishes absent vs malformed credentials (fail-closed),
 * and collects exact bearer strings for pre-pattern redaction.
 */

import {
  base64UrlDecode,
  holdsMandateBearer,
  MANDATE_OFFLINE_PROOF_VERSION,
  parseMandateHandle,
  utf8Decode,
} from "@sibylline-labs/mandate";
import type {
  ExtractedMcpCredential,
  McpHeaders,
  McpRequestContext,
  ParsedMcpCredential,
} from "./types.js";

export const MANDATE_HEADER = "x-mandate";
export const MANDATE_PROOF_HEADER = "x-mandate-proof";
export const MANDATE_SESSION_HEADER = "x-mandate-session";
export const MAX_CREDENTIAL_STRING_BYTES = 65_536;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** Read a header value case-insensitively from Fetch `Headers` or a plain record. */
export function readHeader(headers: McpHeaders | undefined, name: string): string | undefined {
  if (headers === undefined) return undefined;
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    return headers.get(name) ?? undefined;
  }
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers as Record<string, string | ReadonlyArray<string> | undefined>)) {
    if (k.toLowerCase() !== lower || v === undefined) continue;
    return typeof v === "string" ? v : v[0];
  }
  return undefined;
}

function collectSecrets(raw: unknown, out: Array<string>): void {
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (trimmed.length > 0 && holdsMandateBearer(trimmed)) out.push(trimmed);
    return;
  }
  if (!isRecord(raw)) return;
  if (typeof raw.handle === "string" && raw.handle.trim().length > 0) {
    out.push(raw.handle.trim());
  }
  if (typeof raw.token === "string" && holdsMandateBearer(raw.token)) {
    out.push(raw.token.trim());
  }
}

function parseJsonString(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** Parse an untrusted Mandate credential value (offline `mandate-proof@1` or online `mnd_` handle). */
export function parseMcpCredential(
  raw: unknown,
  fallbackSession?: string,
  depth = 0,
): ParsedMcpCredential | null {
  if (depth > 2 || raw === undefined || raw === null) return null;

  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (trimmed.length === 0 || trimmed.length > MAX_CREDENTIAL_STRING_BYTES) return null;
    if (parseMandateHandle(trimmed) !== null) {
      return { kind: "online", handle: trimmed, ...(fallbackSession ? { session: fallbackSession } : {}) };
    }
    if (trimmed.startsWith("{")) {
      const parsed = parseJsonString(trimmed);
      return parsed === undefined ? null : parseMcpCredential(parsed, fallbackSession, depth + 1);
    }
    const decodedBytes = base64UrlDecode(trimmed);
    if (decodedBytes === null) return null;
    const decodedText = utf8Decode(decodedBytes);
    if (decodedText === null || !decodedText.trimStart().startsWith("{")) return null;
    const parsed = parseJsonString(decodedText);
    return parsed === undefined ? null : parseMcpCredential(parsed, fallbackSession, depth + 1);
  }

  if (!isRecord(raw)) return null;

  if (raw.version === MANDATE_OFFLINE_PROOF_VERSION) {
    return { kind: "offline", proof: raw };
  }
  if ("proof" in raw && raw.proof !== undefined) {
    return { kind: "offline", proof: raw.proof };
  }
  if (typeof raw.handle === "string") {
    const handle = raw.handle.trim();
    if (parseMandateHandle(handle) === null) return null;
    const session = typeof raw.session === "string" && raw.session.trim().length > 0
      ? raw.session.trim()
      : fallbackSession;
    return { kind: "online", handle, ...(session ? { session } : {}) };
  }

  return null;
}

function extractSessionHint(params: unknown, context?: McpRequestContext): string | undefined {
  if (isRecord(params) && isRecord(params._meta)) {
    const metaSession = params._meta.mandateSession ?? params._meta.mandate_session;
    if (typeof metaSession === "string" && metaSession.trim().length > 0) {
      return metaSession.trim();
    }
  }
  const headerSession = readHeader(context?.headers, MANDATE_SESSION_HEADER);
  if (headerSession !== undefined && headerSession.trim().length > 0) {
    return headerSession.trim();
  }
  if (typeof context?.sessionId === "string" && context.sessionId.trim().length > 0) {
    return context.sessionId.trim();
  }
  return undefined;
}

/**
 * Extract a Mandate credential from MCP `params._meta.mandate`, HTTP `X-Mandate` /
 * `X-Mandate-Proof` headers, or (when explicitly enabled) `params.arguments._mandate`.
 */
export function extractMcpMandateCredential(
  params: unknown,
  context?: McpRequestContext,
  options: { readonly allowArgumentFallback?: boolean } = {},
): ExtractedMcpCredential {
  const rawSecrets: Array<string> = [];
  const sessionHint = extractSessionHint(params, context);

  // 1. Standard MCP metadata location: params._meta.mandate
  if (isRecord(params) && isRecord(params._meta) && "mandate" in params._meta && params._meta.mandate !== undefined) {
    const raw = params._meta.mandate;
    collectSecrets(raw, rawSecrets);
    return { credential: parseMcpCredential(raw, sessionHint), present: true, rawSecrets };
  }

  // 2. Context metadata override
  if (isRecord(context?.meta) && "mandate" in context.meta && context.meta.mandate !== undefined) {
    const raw = context.meta.mandate;
    collectSecrets(raw, rawSecrets);
    return { credential: parseMcpCredential(raw, sessionHint), present: true, rawSecrets };
  }

  // 3. HTTP transport headers: X-Mandate, X-Mandate-Proof
  const headerVal = readHeader(context?.headers, MANDATE_HEADER) ?? readHeader(context?.headers, MANDATE_PROOF_HEADER);
  if (headerVal !== undefined) {
    collectSecrets(headerVal, rawSecrets);
    return { credential: parseMcpCredential(headerVal, sessionHint), present: true, rawSecrets };
  }

  // 4. Optional fallback: params.arguments._mandate (disabled by default)
  if (
    options.allowArgumentFallback === true &&
    isRecord(params) &&
    isRecord(params.arguments) &&
    "_mandate" in params.arguments &&
    params.arguments._mandate !== undefined
  ) {
    const raw = params.arguments._mandate;
    collectSecrets(raw, rawSecrets);
    return { credential: parseMcpCredential(raw, sessionHint), present: true, rawSecrets };
  }

  return { credential: null, present: false, rawSecrets };
}
