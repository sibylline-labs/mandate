/**
 * Mandate v1 Zero-Backend Interactive Passkey Playground.
 *
 * Uses real `@sibylline-labs/mandate` pure WebCrypto verification and monotonic `narrows()`
 * attenuation directly in the browser with zero network calls and zero persistent secrets.
 */

import {
  attenuateOfflineProof,
  verifyOfflineProof,
  type MandateOfflineProof,
  type VerifyOfflineProofResult,
} from "@sibylline-labs/mandate";
import { PLAYGROUND_PRESETS, presetById } from "./presets.js";
import {
  renderNarrowsPreview,
  renderVerifyResultHtml,
  renderWysiwysHtml,
} from "./render.js";
import { applyTamper, type TamperKind } from "./tamper.js";
import {
  openInStandaloneVerifier,
  runStandaloneVerify,
  switchPlaygroundTab,
} from "./verifier-tab.js";
import {
  enrolBrowserPasskey,
  generateEphemeralHolderKey,
  normalizeScopeLines,
  prepareRootCeremony,
  signPreparedRoot,
  type EnrolledPasskey,
  type EphemeralHolderKey,
  type PreparedRoot,
} from "./webauthn.js";

const $ = <T extends HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing DOM element #${id}`);
  return el as T;
};

interface PlaygroundState {
  passkey: EnrolledPasskey | null;
  activeHolder: EphemeralHolderKey | null;
  prepared: PreparedRoot | null;
  validProof: MandateOfflineProof | null;
  activeProof: MandateOfflineProof | null;
  lastVerified: VerifyOfflineProofResult | null;
  tamperNote: string | null;
}

const state: PlaygroundState = {
  passkey: null,
  activeHolder: null,
  prepared: null,
  validProof: null,
  activeProof: null,
  lastVerified: null,
  tamperNote: null,
};

const currentRpId = (): string => $<HTMLInputElement>("rp-id").value.trim() || location.hostname || "localhost";

function setStatus(id: string, message: string, isError = false): void {
  const el = $(id);
  el.textContent = message;
  el.className = isError ? "status-msg txt-err" : "status-msg txt-ok";
}

async function refreshWysiwys(): Promise<void> {
  const scopes = normalizeScopeLines($<HTMLTextAreaElement>("root-scopes").value);
  const memberId = state.passkey?.memberId ?? "mem_01J00000000000000000000000";
  const prepared = await prepareRootCeremony({
    memberId,
    scopes,
    maxDepth: Number($<HTMLInputElement>("root-depth").value),
    maxUses: Number($<HTMLInputElement>("root-uses").value),
    ttlSeconds: Number($<HTMLInputElement>("root-ttl").value),
    ...(state.activeHolder ? { holderJwk: state.activeHolder.publicJwk } : {}),
  });
  state.prepared = prepared;
  $("wysiwys-preview").innerHTML = renderWysiwysHtml(prepared, state.activeHolder?.thumbprint ?? null);
}

function refreshNarrowsLive(): void {
  const verified = state.lastVerified;
  if (!verified || !verified.ok) {
    $("narrows-preview").innerHTML =
      `<p class="muted small">Sign a root mandate in Step 1 to enable live <code>narrows()</code> attenuation.</p>`;
    return;
  }
  const childTtl = Math.max(60, Number($<HTMLInputElement>("child-ttl").value) || 900);
  const preview = renderNarrowsPreview({
    parentScopes: verified.leaf.scopes,
    parentDepth: verified.leaf.max_depth,
    parentUses: verified.leaf.max_uses,
    parentExp: verified.leaf.exp,
    childScopes: normalizeScopeLines($<HTMLTextAreaElement>("child-scopes").value),
    childDepth: Math.max(0, Number($<HTMLInputElement>("child-depth").value)),
    childUses: Math.max(1, Number($<HTMLInputElement>("child-uses").value)),
    childExp: Math.floor(Date.now() / 1000) + childTtl,
  });
  $("narrows-preview").innerHTML = preview.html;
}

function updateControls(): void {
  const hasKey = state.passkey !== null;
  const hasProof = state.validProof !== null;
  const hasLinks = (state.validProof?.links.length ?? 0) > 0;
  $<HTMLButtonElement>("btn-sign").disabled = !hasKey;
  $<HTMLButtonElement>("btn-attenuate").disabled = !hasProof || state.activeHolder === null;
  $<HTMLButtonElement>("btn-tamper-scope").disabled = !hasProof;
  $<HTMLButtonElement>("btn-tamper-sig").disabled = !hasProof;
  $<HTMLButtonElement>("btn-tamper-uv").disabled = !hasProof;
  $<HTMLButtonElement>("btn-tamper-link").disabled = !hasLinks;
  $<HTMLButtonElement>("btn-restore").disabled = !hasProof;
  $<HTMLButtonElement>("btn-download").disabled = !hasProof;
  $<HTMLButtonElement>("btn-copy-json").disabled = !hasProof;
  $<HTMLButtonElement>("btn-send-verifier").disabled = !hasProof;
}

async function verifyAndRenderActive(): Promise<void> {
  if (!state.activeProof) return;
  const probeScope = $<HTMLInputElement>("probe-scope").value.trim();
  const t0 = performance.now();
  const result = await verifyOfflineProof(state.activeProof, {
    expectedRpId: currentRpId(),
    ...(probeScope ? { requiredScope: probeScope } : {}),
  });
  if (state.tamperNote === null) state.lastVerified = result;
  $("verify-output").innerHTML = renderVerifyResultHtml(result, performance.now() - t0, state.tamperNote);
  $<HTMLTextAreaElement>("proof-json").value = JSON.stringify(state.activeProof, null, 2);
  refreshNarrowsLive();
  updateControls();
}

function loadPreset(id: string): void {
  const preset = presetById(id);
  $<HTMLTextAreaElement>("root-scopes").value = preset.rootScopes.join("\n");
  $<HTMLInputElement>("root-depth").value = String(preset.maxDepth);
  $<HTMLInputElement>("root-uses").value = String(preset.maxUses);
  $<HTMLInputElement>("root-ttl").value = String(preset.ttlSeconds);
  $<HTMLTextAreaElement>("child-scopes").value = preset.narrowedChildScopes.join("\n");
  $<HTMLInputElement>("child-depth").value = String(Math.max(0, preset.maxDepth - 1));
  $<HTMLInputElement>("child-uses").value = String(Math.max(1, Math.min(2, preset.maxUses)));
  $<HTMLInputElement>("child-ttl").value = "900";
  $<HTMLInputElement>("probe-scope").value = preset.probeScope;
  void refreshWysiwys();
  refreshNarrowsLive();
}

async function handleEnrol(): Promise<void> {
  try {
    setStatus("key-status", "Waiting for Touch ID / Security Key enrolment…");
    const passkey = await enrolBrowserPasskey($<HTMLInputElement>("signer-name").value, currentRpId());
    state.passkey = passkey;
    state.activeHolder = await generateEphemeralHolderKey();
    setStatus("key-status", `Enrolled ES256 passkey (${passkey.credentialId.slice(0, 14)}…) · ${passkey.memberId}`);
    await refreshWysiwys();
    updateControls();
  } catch (err) {
    setStatus("key-status", err instanceof Error ? err.message : String(err), true);
  }
}

async function handleSignRoot(): Promise<void> {
  if (!state.passkey) return;
  try {
    state.activeHolder = await generateEphemeralHolderKey();
    await refreshWysiwys();
    if (!state.prepared) throw new Error("Root ceremony could not be prepared.");
    setStatus("sign-status", "Confirming WebAuthn passkey assertion (UP=1, UV=1)…");
    const proof = await signPreparedRoot(state.prepared, state.passkey);
    state.validProof = proof;
    state.activeProof = proof;
    state.tamperNote = null;
    setStatus("sign-status", "Signed root mandate with hardware passkey (mandate-proof@1).");
    await verifyAndRenderActive();
  } catch (err) {
    setStatus("sign-status", err instanceof Error ? err.message : String(err), true);
  }
}

async function handleAttenuate(): Promise<void> {
  if (!state.validProof || !state.activeHolder) return;
  try {
    const childDepth = Math.max(0, Number($<HTMLInputElement>("child-depth").value));
    const childUses = Math.max(1, Number($<HTMLInputElement>("child-uses").value));
    const childTtl = Math.max(60, Number($<HTMLInputElement>("child-ttl").value) || 900);
    const nextHolder = childDepth > 0 ? await generateEphemeralHolderKey() : null;
    const result = await attenuateOfflineProof(
      state.validProof,
      state.activeHolder.privateKey,
      {
        scopes: normalizeScopeLines($<HTMLTextAreaElement>("child-scopes").value),
        max_depth: childDepth,
        max_uses: childUses,
        exp: Math.floor(Date.now() / 1000) + childTtl,
        ...(nextHolder ? { cnf: { jwk: nextHolder.publicJwk } } : {}),
      },
      { expectedRpId: currentRpId() },
    );
    if (!result.ok) {
      setStatus("attenuate-status", `Refused (${result.code}): ${result.detail}`, true);
      return;
    }
    state.validProof = result.proof;
    state.activeProof = result.proof;
    state.activeHolder = nextHolder;
    state.tamperNote = null;
    $<HTMLInputElement>("child-depth").value = String(Math.max(0, childDepth - 1));
    setStatus("attenuate-status", `Appended attenuated ES256 link #${result.proof.links.length} (parent_digest ${result.parentDigest.slice(0, 12)}…).`);
    await verifyAndRenderActive();
  } catch (err) {
    setStatus("attenuate-status", err instanceof Error ? err.message : String(err), true);
  }
}

async function handleTamper(kind: TamperKind): Promise<void> {
  if (!state.validProof) return;
  try {
    const outcome = applyTamper(state.validProof, kind);
    state.activeProof = outcome.proof;
    state.tamperNote = `${outcome.summary} — expected refusal: ${outcome.expectedCode}`;
    await verifyAndRenderActive();
  } catch (err) {
    setStatus("tamper-status", err instanceof Error ? err.message : String(err), true);
  }
}

function wireEvents(): void {
  $<HTMLInputElement>("rp-id").value = location.hostname || "localhost";
  const select = $<HTMLSelectElement>("preset-select");
  select.innerHTML = PLAYGROUND_PRESETS.map((p) => `<option value="${p.id}">${p.label} — ${p.latticeBadge}</option>`).join("");
  select.addEventListener("change", () => loadPreset(select.value));

  for (const id of ["root-scopes", "root-depth", "root-uses", "root-ttl"]) $(id).addEventListener("input", () => void refreshWysiwys());
  for (const id of ["child-scopes", "child-depth", "child-uses", "child-ttl"]) $(id).addEventListener("input", refreshNarrowsLive);
  $("probe-scope").addEventListener("input", () => void verifyAndRenderActive());

  $("btn-preset-narrow").addEventListener("click", () => {
    $<HTMLTextAreaElement>("child-scopes").value = presetById(select.value).narrowedChildScopes.join("\n");
    refreshNarrowsLive();
  });
  $("btn-preset-widen").addEventListener("click", () => {
    $<HTMLTextAreaElement>("child-scopes").value = presetById(select.value).widenedChildScopes.join("\n");
    refreshNarrowsLive();
  });
  $("btn-enrol").addEventListener("click", () => void handleEnrol());
  $("btn-sign").addEventListener("click", () => void handleSignRoot());
  $("btn-attenuate").addEventListener("click", () => void handleAttenuate());
  $("btn-tamper-scope").addEventListener("click", () => void handleTamper("scope-byte"));
  $("btn-tamper-sig").addEventListener("click", () => void handleTamper("signature-byte"));
  $("btn-tamper-uv").addEventListener("click", () => void handleTamper("clear-uv"));
  $("btn-tamper-link").addEventListener("click", () => void handleTamper("child-link-byte"));
  $("btn-restore").addEventListener("click", () => {
    if (!state.validProof) return;
    state.activeProof = state.validProof;
    state.tamperNote = null;
    setStatus("tamper-status", "Restored untampered proof bundle.");
    void verifyAndRenderActive();
  });
  $("btn-verify-raw").addEventListener("click", async () => {
    try {
      state.activeProof = JSON.parse($<HTMLTextAreaElement>("proof-json").value) as MandateOfflineProof;
      state.tamperNote = "Verifying custom edited JSON";
      await verifyAndRenderActive();
    } catch (err) {
      setStatus("tamper-status", err instanceof Error ? err.message : String(err), true);
    }
  });
  $("btn-download").addEventListener("click", () => {
    if (!state.validProof) return;
    const blob = new Blob([`${JSON.stringify(state.validProof, null, 2)}\n`], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "mandate-proof.json";
    a.click();
    setStatus("export-status", "Downloaded mandate-proof.json.");
  });
  $("btn-copy-json").addEventListener("click", async () => {
    if (!state.validProof) return;
    const text = `${JSON.stringify(state.validProof, null, 2)}\n`;
    await navigator.clipboard?.writeText(text).catch(() => {});
    setStatus("export-status", `Copied proof bundle (${text.length} bytes).`);
  });
  $("btn-send-verifier").addEventListener("click", () => {
    if (!state.validProof) return;
    openInStandaloneVerifier(JSON.stringify(state.validProof, null, 2), currentRpId(), $<HTMLInputElement>("probe-scope").value.trim());
  });
  $("btn-standalone-verify").addEventListener("click", () => void runStandaloneVerify());
  $("tab-ceremony").addEventListener("click", () => switchPlaygroundTab("ceremony"));
  $("tab-verifier").addEventListener("click", () => switchPlaygroundTab("verifier"));
}

wireEvents();
loadPreset(PLAYGROUND_PRESETS[0]!.id);
updateControls();
