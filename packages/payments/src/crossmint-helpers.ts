/**
 * Pure inspection helpers for Crossmint `/api/unstable` order-intent rail states
 * (Visa Intelligent Commerce verification, PCI CVC recollection).
 */

import type { CrossmintOrderIntent } from "./crossmint-types.js";

/** Returns true when Crossmint requires PCI CVC recollection before `encrypted-card` can pay. */
export function hasPendingCvcRecollection(intent: Pick<CrossmintOrderIntent, "rails">): boolean {
  return intent.rails.some((rail) => rail.status === "pending_cvc_recollection");
}

/** Returns true when Crossmint requires buyer verification (e.g. VIC passkey/OTP) before minting. */
export function hasPendingVerification(intent: Pick<CrossmintOrderIntent, "rails" | "verificationConfig">): boolean {
  return (
    intent.verificationConfig !== undefined ||
    intent.rails.some((rail) => rail.status === "pending_verification" || rail.status === "verification_required")
  );
}
