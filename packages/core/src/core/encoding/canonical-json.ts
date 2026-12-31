/**
 * Deterministic canonical JSON serialization for cryptographic digests.
 *
 * Object keys are sorted recursively in UTF-16 code-point order with no
 * whitespace. Object properties whose value is `undefined` are omitted, and
 * `undefined` array elements serialize as `null` (matching `JSON.stringify`).
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? "null" : canonicalJson(item)));
    return `[${items.join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const entries = Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`);
  return `{${entries.join(",")}}`;
}

/**
 * Return `true` when objects and arrays in `value` nest more than `limit` levels deep.
 *
 * `canonicalJson` recurses once per level, so a verifier calls this first on untrusted input.
 * It recurses at most `limit` times itself.
 */
export function exceedsJsonDepth(value: unknown, limit: number): boolean {
  if (value === null || typeof value !== "object") return false;
  return limit === 0 || Object.values(value).some((item) => exceedsJsonDepth(item, limit - 1));
}

/** Alias preserving compatibility with existing Mandate consumers. */
export const mandateCanonicalJson = canonicalJson;
