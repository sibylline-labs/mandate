/**
 * Credential extraction and bearer-secret harvesting for Executor tool inputs.
 */

import {
  base64UrlDecode,
  holdsMandateBearer,
  MANDATE_OFFLINE_PROOF_VERSION,
  parseMandateHandle,
  utf8Decode,
} from "@sibylline-labs/mandate";
import type { ExtractedExecutorCredential, ParsedExecutorCredential } from "./types.js";

export const DEFAULT_CREDENTIAL_FIELDS: ReadonlyArray<string> = ["_mandate", "mandate"];
export const MAX_CREDENTIAL_STRING_BYTES = 65_536;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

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

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** Parse an untrusted Mandate credential (offline `mandate-proof@1` or online `mnd_` handle). */
export function parseMandateCredential(
  raw: unknown,
  fallbackSession?: string,
  depth = 0,
): ParsedExecutorCredential | null {
  if (depth > 2 || raw === undefined || raw === null) return null;

  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (trimmed.length === 0 || trimmed.length > MAX_CREDENTIAL_STRING_BYTES) return null;
    if (parseMandateHandle(trimmed) !== null) {
      return { kind: "online", handle: trimmed, ...(fallbackSession ? { session: fallbackSession } : {}) };
    }
    if (trimmed.startsWith("{")) {
      const parsed = parseJson(trimmed);
      return parsed === undefined ? null : parseMandateCredential(parsed, fallbackSession, depth + 1);
    }
    const bytes = base64UrlDecode(trimmed);
    if (bytes === null) return null;
    const text = utf8Decode(bytes);
    if (text === null || !text.trimStart().startsWith("{")) return null;
    const parsed = parseJson(text);
    return parsed === undefined ? null : parseMandateCredential(parsed, fallbackSession, depth + 1);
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

/** Extract a Mandate credential from a decoded Executor `toolInput` object. */
export function extractCredentialFromInput(
  toolInput: unknown,
  fields: ReadonlyArray<string> = DEFAULT_CREDENTIAL_FIELDS,
  fallbackSession?: string,
): ExtractedExecutorCredential {
  const rawSecrets: Array<string> = [];
  if (!isRecord(toolInput)) {
    return { credential: null, present: false, rawSecrets };
  }

  const inputSession =
    typeof toolInput._mandateSession === "string" && toolInput._mandateSession.trim().length > 0
      ? toolInput._mandateSession.trim()
      : fallbackSession;

  for (const field of fields) {
    if (Object.hasOwn(toolInput, field) && toolInput[field] !== undefined) {
      const raw = toolInput[field];
      collectSecrets(raw, rawSecrets);
      return {
        credential: parseMandateCredential(raw, inputSession),
        present: true,
        rawSecrets,
      };
    }
  }

  return { credential: null, present: false, rawSecrets };
}

/** Return a shallow copy of `toolInput` without Mandate transport fields. */
export function stripCredentialFromInput<T extends Record<string, unknown>>(
  toolInput: T,
  fields: ReadonlyArray<string> = DEFAULT_CREDENTIAL_FIELDS,
): Omit<T, "_mandate" | "mandate" | "_mandateSession"> {
  const skip = new Set<string>([...fields, "_mandateSession"]);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(toolInput)) {
    if (!skip.has(k)) out[k] = v;
  }
  return out as Omit<T, "_mandate" | "mandate" | "_mandateSession">;
}
