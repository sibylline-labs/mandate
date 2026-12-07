/**
 * Standalone Offline Proof Verifier tab (`mandate-proof@1` and legacy `mandate-offline-proof@1`).
 */

import {
  MANDATE_LEGACY_PROOF_VERSION,
  verifyAttestationBundle,
  verifyOfflineProof,
} from "@sibylline-labs/mandate";
import {
  renderInvalidJsonHtml,
  renderLegacyResultHtml,
  renderVerifyResultHtml,
} from "./render.js";

const byId = <T extends HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing DOM element #${id}`);
  return el as T;
};

/** Switch between the Interactive Passkey Ceremony and Standalone Offline Verifier tabs. */
export function switchPlaygroundTab(tab: "ceremony" | "verifier"): void {
  byId("panel-ceremony").hidden = tab !== "ceremony";
  byId("panel-verifier").hidden = tab !== "verifier";
  byId("tab-ceremony").classList.toggle("tab-active", tab === "ceremony");
  byId("tab-verifier").classList.toggle("tab-active", tab === "verifier");
}

/** Verify the proof JSON currently pasted into the Standalone Offline Verifier tab. */
export async function runStandaloneVerify(): Promise<void> {
  const raw = byId<HTMLTextAreaElement>("standalone-input").value.trim();
  const rpId = byId<HTMLInputElement>("standalone-rpid").value.trim();
  const scope = byId<HTMLInputElement>("standalone-scope").value.trim();
  const out = byId("standalone-output");
  try {
    const parsed = JSON.parse(raw) as { version?: unknown };
    const t0 = performance.now();
    if (parsed.version === MANDATE_LEGACY_PROOF_VERSION) {
      const legacy = await verifyAttestationBundle(parsed, { ...(rpId ? { expectedRpId: rpId } : {}) });
      out.innerHTML = renderLegacyResultHtml(legacy, performance.now() - t0);
      return;
    }
    const res = await verifyOfflineProof(parsed, {
      ...(rpId ? { expectedRpId: rpId } : {}),
      ...(scope ? { requiredScope: scope } : {}),
    });
    out.innerHTML = renderVerifyResultHtml(res, performance.now() - t0, null)
      .replaceAll('data-testid="verify-', 'data-testid="standalone-');
  } catch (err) {
    out.innerHTML = renderInvalidJsonHtml(err instanceof Error ? err.message : String(err));
  }
}

/** Populate the standalone verifier tab from an exported proof bundle and verify immediately. */
export function openInStandaloneVerifier(proofJson: string, rpId: string, requiredScope: string): void {
  byId<HTMLTextAreaElement>("standalone-input").value = proofJson;
  byId<HTMLInputElement>("standalone-rpid").value = rpId;
  byId<HTMLInputElement>("standalone-scope").value = requiredScope;
  switchPlaygroundTab("verifier");
  void runStandaloneVerify();
}
