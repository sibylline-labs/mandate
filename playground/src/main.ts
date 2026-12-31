/**
 * Mandate v1 Zero-Backend Interactive Passkey & Edge HTTP PoP Playground.
 *
 * Uses real `@sibylline-labs/mandate` pure WebCrypto verification, monotonic `narrows()`
 * attenuation, and HTTP Request PoP (`mandate-pop+jws`) directly in the browser.
 */

import {
  attenuateOfflineProof,
  verifyOfflineProof,
  type MandateOfflineProof,
  type P256PublicJwk,
  type VerifyOfflineProofResult,
} from "@sibylline-labs/mandate";
import { EdgePopController, renderEdgePopResultHtml, type EdgePopScenario } from "./edge-pop.js";
import { applyPresetToDom, PLAYGROUND_PRESETS, presetById } from "./presets.js";
import { renderNarrowsPreview, renderVerifyResultHtml, renderWysiwysHtml } from "./render.js";
import { enrolSimulatedKey, pageOrigin } from "./simulated-key.js";
import { applyTamper, type TamperKind } from "./tamper.js";
import {
  copyProofBundle,
  downloadProofBundle,
  openInStandaloneVerifier,
  runStandaloneVerify,
  setStatus,
  switchPlaygroundTab,
  updateKeyModeBadge,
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

const state: {
  passkey: EnrolledPasskey | null;
  activeHolder: EphemeralHolderKey | null;
  prepared: PreparedRoot | null;
  validProof: MandateOfflineProof | null;
  activeProof: MandateOfflineProof | null;
  lastVerified: VerifyOfflineProofResult | null;
  tamperNote: string | null;
} = {
  passkey: null,
  activeHolder: null,
  prepared: null,
  validProof: null,
  activeProof: null,
  lastVerified: null,
  tamperNote: null,
};

const edgePop = new EdgePopController();
const defaultRpId = (): string => window.location.hostname || "localhost";
const currentRpId = (): string => $<HTMLInputElement>("rp-id").value.trim() || defaultRpId();
const currentOrigin = (): string => pageOrigin(currentRpId());
/** The passkey enrolled in Step 01 is the only one whose mandates this page accepts. */
const enrolledKeys = (): ReadonlyArray<P256PublicJwk> => (state.passkey ? [state.passkey.publicKeyJwk] : []);
const errMsg = (err: unknown): string => (err instanceof Error ? err.message : String(err));

async function refreshWysiwys(): Promise<void> {
  const scopes = normalizeScopeLines($<HTMLTextAreaElement>("root-scopes").value);
  const memberId = state.passkey?.memberId ?? "mem_01J00000000000000000000000";
  state.prepared = await prepareRootCeremony({
    memberId,
    scopes,
    maxDepth: Number($<HTMLInputElement>("root-depth").value),
    maxUses: Number($<HTMLInputElement>("root-uses").value),
    ttlSeconds: Number($<HTMLInputElement>("root-ttl").value),
    ...(state.activeHolder ? { holderJwk: state.activeHolder.publicJwk } : {}),
  });
  $("wysiwys-preview").innerHTML = renderWysiwysHtml(state.prepared, state.activeHolder?.thumbprint ?? null);
}

function refreshNarrowsLive(): void {
  const verified = state.lastVerified;
  if (!verified || !verified.ok) {
    $("narrows-preview").innerHTML =
      `<p class="muted small">Sign a root mandate in Step 01 to enable live <code>narrows()</code> attenuation.</p>`;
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
  const hasProof = state.validProof !== null;
  const canAttenuate = hasProof && state.activeHolder !== null && Boolean(state.lastVerified?.ok && state.lastVerified.leaf.max_depth > 0);
  const canPop = hasProof && state.activeHolder !== null;

  $<HTMLButtonElement>("btn-sign").disabled = state.passkey === null;
  $<HTMLButtonElement>("btn-attenuate").disabled = !canAttenuate;
  $<HTMLButtonElement>("btn-tamper-link").disabled = (state.validProof?.links.length ?? 0) === 0;
  for (const id of ["btn-tamper-scope", "btn-tamper-sig", "btn-tamper-uv", "btn-restore", "btn-download", "btn-copy-json", "btn-send-verifier"]) {
    $<HTMLButtonElement>(id).disabled = !hasProof;
  }
  for (const id of ["btn-pop-ok", "btn-pop-replay-path", "btn-pop-no-key", "btn-pop-tamper", "btn-pop-replay-jti"]) {
    $<HTMLButtonElement>(id).disabled = !canPop;
  }
  updateKeyModeBadge(state.passkey?.mode ?? null);
}

async function verifyAndRenderActive(): Promise<void> {
  if (!state.activeProof) return;
  const probeScope = $<HTMLInputElement>("probe-scope").value.trim();
  const t0 = performance.now();
  const result = await verifyOfflineProof(state.activeProof, {
    expectedRpId: currentRpId(),
    expectedOrigin: currentOrigin(),
    enrolledRootKeys: enrolledKeys(),
    ...(probeScope ? { requiredScope: probeScope } : {}),
  });
  if (state.tamperNote === null) state.lastVerified = result;
  $("verify-output").innerHTML = renderVerifyResultHtml(result, performance.now() - t0, state.tamperNote, state.passkey?.mode);
  $<HTMLTextAreaElement>("proof-json").value = JSON.stringify(state.activeProof, null, 2);
  refreshNarrowsLive();
  updateControls();
}

function loadPreset(id: string): void {
  applyPresetToDom(presetById(id));
  void refreshWysiwys();
  refreshNarrowsLive();
}

async function handleEnrol(mode: "hardware" | "simulated"): Promise<void> {
  try {
    setStatus("key-status", mode === "hardware" ? "Waiting for Touch ID / Security Key enrolment…" : "Generating ephemeral P-256 software key…");
    const signer = $<HTMLInputElement>("signer-name").value;
    const passkey = mode === "hardware" ? await enrolBrowserPasskey(signer, currentRpId()) : await enrolSimulatedKey(signer, currentRpId());
    state.passkey = passkey;
    state.activeHolder = await generateEphemeralHolderKey();
    setStatus(
      "key-status",
      mode === "hardware"
        ? `Enrolled ES256 passkey (${passkey.credentialId.slice(0, 14)}…) · ${passkey.memberId}`
        : `Active Simulated Software Key (${passkey.credentialId.slice(0, 14)}…) · non-hardware demo mode`,
      mode === "simulated" ? "warn" : "ok",
    );
    await refreshWysiwys();
    updateControls();
  } catch (err) {
    setStatus("key-status", errMsg(err), "err");
  }
}

async function handleSignRoot(): Promise<void> {
  if (!state.passkey) return;
  try {
    state.activeHolder = await generateEphemeralHolderKey();
    await refreshWysiwys();
    if (!state.prepared) throw new Error("Root ceremony could not be prepared.");
    const isSim = state.passkey.mode === "simulated";
    setStatus("sign-status", isSim ? "Signing with Simulated Software Key…" : "Confirming WebAuthn passkey assertion (UP=1, UV=1)…");
    const proof = await signPreparedRoot(state.prepared, state.passkey);
    state.validProof = proof;
    state.activeProof = proof;
    state.tamperNote = null;
    edgePop.reset();
    setStatus("sign-status", isSim ? "Signed root mandate with Simulated Software Key (demo only)." : "Signed root mandate with hardware passkey (mandate-proof@1).", isSim ? "warn" : "ok");
    await verifyAndRenderActive();
  } catch (err) {
    setStatus("sign-status", errMsg(err), "err");
  }
}

async function handleAttenuate(): Promise<void> {
  if (!state.validProof || !state.activeHolder) return;
  try {
    const childDepth = Math.max(0, Number($<HTMLInputElement>("child-depth").value));
    const childUses = Math.max(1, Number($<HTMLInputElement>("child-uses").value));
    const childTtl = Math.max(60, Number($<HTMLInputElement>("child-ttl").value) || 900);
    const nextHolder = await generateEphemeralHolderKey();
    const result = await attenuateOfflineProof(
      state.validProof,
      state.activeHolder.privateKey,
      {
        scopes: normalizeScopeLines($<HTMLTextAreaElement>("child-scopes").value),
        max_depth: childDepth,
        max_uses: childUses,
        exp: Math.floor(Date.now() / 1000) + childTtl,
        cnf: { jwk: nextHolder.publicJwk },
      },
      { expectedRpId: currentRpId(), expectedOrigin: currentOrigin() },
    );
    if (!result.ok) return setStatus("attenuate-status", `Refused (${result.code}): ${result.detail}`, "err");
    state.validProof = result.proof;
    state.activeProof = result.proof;
    state.activeHolder = nextHolder;
    state.tamperNote = null;
    edgePop.reset();
    $<HTMLInputElement>("child-depth").value = String(Math.max(0, childDepth - 1));
    setStatus("attenuate-status", `Appended attenuated ES256 link #${result.proof.links.length} (parent_digest ${result.parentDigest.slice(0, 12)}…).`);
    await verifyAndRenderActive();
  } catch (err) {
    setStatus("attenuate-status", errMsg(err), "err");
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
    setStatus("tamper-status", errMsg(err), "err");
  }
}

async function handleEdgePop(scenario: EdgePopScenario): Promise<void> {
  if (!state.validProof || !state.activeHolder) return;
  try {
    const preset = presetById($<HTMLSelectElement>("preset-select").value);
    const outcome = await edgePop.run(scenario, {
      proof: state.validProof,
      holder: state.activeHolder,
      rpId: currentRpId(),
      origin: currentOrigin(),
      enrolledRootKeys: enrolledKeys(),
      targetUrl: $<HTMLInputElement>("edge-url").value.trim() || preset.edgeUrl,
      altPathUrl: preset.edgeAltPathUrl,
    });
    $("edge-pop-output").innerHTML = renderEdgePopResultHtml(outcome);
  } catch (err) {
    setStatus("edge-pop-status", errMsg(err), "err");
  }
}

function wireEvents(): void {
  $<HTMLInputElement>("rp-id").value = defaultRpId();
  const select = $<HTMLSelectElement>("preset-select");
  select.innerHTML = PLAYGROUND_PRESETS.map((p) => `<option value="${p.id}">${p.label} — ${p.latticeBadge}</option>`).join("");
  select.addEventListener("change", () => loadPreset(select.value));

  for (const id of ["root-scopes", "root-depth", "root-uses", "root-ttl"]) $(id).addEventListener("input", () => void refreshWysiwys());
  for (const id of ["child-scopes", "child-depth", "child-uses", "child-ttl"]) $(id).addEventListener("input", refreshNarrowsLive);
  $("probe-scope").addEventListener("input", () => void verifyAndRenderActive());

  $("btn-preset-narrow").addEventListener("click", () => { $<HTMLTextAreaElement>("child-scopes").value = presetById(select.value).narrowedChildScopes.join("\n"); refreshNarrowsLive(); });
  $("btn-preset-widen").addEventListener("click", () => { $<HTMLTextAreaElement>("child-scopes").value = presetById(select.value).widenedChildScopes.join("\n"); refreshNarrowsLive(); });
  $("btn-enrol").addEventListener("click", () => void handleEnrol("hardware"));
  $("btn-enrol-sim").addEventListener("click", () => void handleEnrol("simulated"));
  $("btn-sign").addEventListener("click", () => void handleSignRoot());
  $("btn-attenuate").addEventListener("click", () => void handleAttenuate());

  for (const [id, kind] of [["btn-tamper-scope", "scope-byte"], ["btn-tamper-sig", "signature-byte"], ["btn-tamper-uv", "clear-uv"], ["btn-tamper-link", "child-link-byte"]] as const) {
    $(id).addEventListener("click", () => void handleTamper(kind));
  }
  for (const [id, scenario] of [["btn-pop-ok", "authorized-get"], ["btn-pop-replay-path", "replay-diff-path"], ["btn-pop-no-key", "stolen-no-key"], ["btn-pop-tamper", "flip-pop-byte"], ["btn-pop-replay-jti", "replay-same-jti"]] as const) {
    $(id).addEventListener("click", () => void handleEdgePop(scenario));
  }

  $("btn-restore").addEventListener("click", () => { if (!state.validProof) return; state.activeProof = state.validProof; state.tamperNote = null; setStatus("tamper-status", "Restored untampered proof bundle."); void verifyAndRenderActive(); });
  $("btn-verify-raw").addEventListener("click", async () => { try { state.activeProof = JSON.parse($<HTMLTextAreaElement>("proof-json").value) as MandateOfflineProof; state.tamperNote = "Verifying custom edited JSON"; await verifyAndRenderActive(); } catch (err) { setStatus("tamper-status", errMsg(err), "err"); } });
  $("btn-download").addEventListener("click", () => { if (!state.validProof) return; downloadProofBundle(state.validProof); setStatus("export-status", "Downloaded mandate-proof.json."); });
  $("btn-copy-json").addEventListener("click", async () => { if (!state.validProof) return; setStatus("export-status", `Copied proof bundle (${await copyProofBundle(state.validProof)} bytes).`); });
  $("btn-send-verifier").addEventListener("click", () => { if (!state.validProof) return; openInStandaloneVerifier(JSON.stringify(state.validProof, null, 2), currentRpId(), currentOrigin(), $<HTMLInputElement>("probe-scope").value.trim()); });
  $("btn-standalone-verify").addEventListener("click", () => void runStandaloneVerify());
  $("tab-ceremony").addEventListener("click", () => switchPlaygroundTab("ceremony"));
  $("tab-verifier").addEventListener("click", () => switchPlaygroundTab("verifier"));
}

wireEvents();
loadPreset(PLAYGROUND_PRESETS[0]!.id);
updateControls();
