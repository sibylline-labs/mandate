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
  const origin = byId<HTMLInputElement>("standalone-origin").value.trim();
  const scope = byId<HTMLInputElement>("standalone-scope").value.trim();
  const pins = {
    ...(rpId ? { expectedRpId: rpId } : {}),
    ...(origin ? { expectedOrigin: origin } : {}),
  };
  const out = byId("standalone-output");
  try {
    const parsed = JSON.parse(raw) as { version?: unknown };
    const t0 = performance.now();
    if (parsed.version === MANDATE_LEGACY_PROOF_VERSION) {
      const legacy = await verifyAttestationBundle(parsed, pins);
      out.innerHTML = renderLegacyResultHtml(legacy, performance.now() - t0);
      return;
    }
    const res = await verifyOfflineProof(parsed, {
      ...pins,
      // This tab only explains a pasted proof and grants nothing, so it accepts any passkey and its check list says so.
      allowUnenrolledRoot: true,
      ...(scope ? { requiredScope: scope } : {}),
    });
    out.innerHTML = renderVerifyResultHtml(res, performance.now() - t0, null)
      .replaceAll('data-testid="verify-', 'data-testid="standalone-');
  } catch (err) {
    out.innerHTML = renderInvalidJsonHtml(err instanceof Error ? err.message : String(err));
  }
}

/** Populate the standalone verifier tab from an exported proof bundle and verify immediately. */
export function openInStandaloneVerifier(proofJson: string, rpId: string, origin: string, requiredScope: string): void {
  byId<HTMLTextAreaElement>("standalone-input").value = proofJson;
  byId<HTMLInputElement>("standalone-rpid").value = rpId;
  byId<HTMLInputElement>("standalone-origin").value = origin;
  byId<HTMLInputElement>("standalone-scope").value = requiredScope;
  switchPlaygroundTab("verifier");
  void runStandaloneVerify();
}

/** Download a JSON proof bundle to disk as `mandate-proof.json`. */
export function downloadProofBundle(proof: unknown): void {
  const blob = new Blob([`${JSON.stringify(proof, null, 2)}\n`], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "mandate-proof.json";
  a.click();
}

/** Copy a JSON proof bundle to the clipboard, returning its byte length. */
export async function copyProofBundle(proof: unknown): Promise<number> {
  const text = `${JSON.stringify(proof, null, 2)}\n`;
  await navigator.clipboard?.writeText(text).catch(() => {});
  return text.length;
}

/** Render a status line with ok, warn, or error tone. */
export function setStatus(id: string, message: string, tone: "ok" | "err" | "warn" = "ok"): void {
  const el = byId(id);
  el.textContent = message;
  el.className = tone === "err" ? "status-msg txt-err" : tone === "warn" ? "status-msg txt-warn" : "status-msg txt-ok";
}

/** Update the Step 01 key-mode badge (hardware passkey vs simulated demo key). */
export function updateKeyModeBadge(mode: "hardware" | "simulated" | null): void {
  const badge = byId("key-mode-badge");
  if (mode === null) {
    badge.className = "pill pill-muted";
    badge.textContent = "NO KEY ENROLLED";
  } else if (mode === "simulated") {
    badge.className = "pill pill-warn";
    badge.textContent = "SIMULATED SOFTWARE KEY · DEMO ONLY";
  } else {
    badge.className = "pill pill-ok";
    badge.textContent = "HARDWARE PASSKEY · WEBAUTHN UP=1 UV=1";
  }
}
