import { useRef } from "react";

export function decodeJwtSubAndExp(jwt: string): { sub: string | null; exp: number | null } {
  try {
    const part = jwt.split(".")[1];
    if (!part) return { sub: null, exp: null };
    const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
    const json = JSON.parse(atob(b64)) as { sub?: unknown; exp?: unknown };
    return {
      sub: typeof json.sub === "string" ? json.sub : null,
      exp: typeof json.exp === "number" ? json.exp : null,
    };
  } catch {
    return { sub: null, exp: null };
  }
}

/**
 * Latch a Crossmint buyer JWT for the lifetime of an iframe session while its `sub`
 * stays unchanged and it is not near expiry. Prevents background query refetches
 * (which mint a fresh `iat` JWT) from changing the iframe `src` and wiping card inputs.
 */
export function useStableIframeJwt(jwt: string): string {
  const latchedRef = useRef<{ jwt: string; sub: string | null; exp: number | null } | null>(null);
  const incoming = decodeJwtSubAndExp(jwt);
  const nowSec = Math.floor(Date.now() / 1000);
  const prev = latchedRef.current;
  if (!prev || prev.sub !== incoming.sub || (prev.exp !== null && prev.exp - nowSec < 60)) {
    const next = { jwt, sub: incoming.sub, exp: incoming.exp };
    latchedRef.current = next;
    return next.jwt;
  }
  return prev.jwt;
}
