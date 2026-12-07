/**
 * Crockford Base32 ULID generator and validator using WebCrypto randomness.
 */

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export const ULID_PATTERN_SOURCE = "[0-9A-HJKMNP-TV-Z]{26}";
const ULID_RE = new RegExp(`^${ULID_PATTERN_SOURCE}$`);

/** Return `true` when `raw` is a 26-character uppercase Crockford ULID. */
export function isUlid(raw: unknown): raw is string {
  return typeof raw === "string" && ULID_RE.test(raw);
}

/**
 * Create a ULID factory over an injected millisecond clock: 48-bit timestamp
 * followed by 80 bits of `crypto.getRandomValues` entropy.
 */
export function createUlidFactory(nowMs: () => number = () => Date.now()): () => string {
  return () => {
    let time = Math.max(0, Math.floor(nowMs()));
    let out = "";
    for (let i = 0; i < 10; i++) {
      out = CROCKFORD[time % 32]! + out;
      time = Math.floor(time / 32);
    }
    const random = crypto.getRandomValues(new Uint8Array(16));
    for (let i = 0; i < 16; i++) {
      out += CROCKFORD[random[i]! % 32]!;
    }
    return out;
  };
}

/** Generate a single ULID using the wall clock. */
export function generateUlid(): string {
  return createUlidFactory()();
}
