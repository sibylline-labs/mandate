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

/** Alias preserving compatibility with existing Mandate consumers. */
export const mandateCanonicalJson = canonicalJson;
