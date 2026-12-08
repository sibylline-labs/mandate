/**
 * Safe DOM rendering helpers for the Mandate Passkey Playground.
 * All dynamic text is HTML-escaped before insertion so untrusted proofs cannot inject markup.
 */

import {
  describeMandateScope,
  narrowsAll,
  type VerifyAttestationResult,
  type VerifyCheck,
  type VerifyOfflineProofResult,
} from "@sibylline-labs/mandate";
import type { KeyMode, PreparedRoot } from "./webauthn.js";

function esc(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatIso(epochSeconds: number): string {
  return new Date(epochSeconds * 1000).toISOString().replace(".000Z", "Z");
}

/** Render the WYSIWYS pre-sign card: plain-English sentences, grant diff, canonical bytes & digest. */
export function renderWysiwysHtml(prepared: PreparedRoot, holderThumbprint: string | null): string {
  const sentences = prepared.sentences
    .map(({ scope, sentence }) =>
      sentence
        ? `<li><span class="pill pill-ok">REGISTERED</span> <strong>${esc(sentence)}</strong><div class="mono muted small">${esc(scope)}</div></li>`
        : `<li><span class="pill pill-err">UNREGISTERED</span> <code class="mono">${esc(scope)}</code></li>`,
    )
    .join("");
  const cnfLine = holderThumbprint
    ? `Ephemeral P-256 cnf.jwk (${esc(holderThumbprint)}…)`
    : "Generated automatically on sign";
  return `
    <div class="wysiwys-grid">
      <div>
        <div class="label-cap">1. Plain-Language Authority</div>
        <ul class="sentence-list">${sentences || `<li class="muted">Enter at least one canonical scope.</li>`}</ul>
      </div>
      <div>
        <div class="label-cap">2. Grant Diff (Empty → Root)</div>
        <dl class="diff-dl">
          <dt>Principal</dt><dd class="mono">${esc(prepared.request.principal.member_id)}</dd>
          <dt>Limits</dt><dd class="mono tabular">max_depth=${prepared.request.max_depth} · max_uses=${prepared.request.max_uses}</dd>
          <dt>Expires</dt><dd class="mono tabular">${esc(formatIso(prepared.request.exp))}</dd>
          <dt>Delegation Key</dt><dd class="mono">${cnfLine}</dd>
        </dl>
      </div>
    </div>
    <div class="digest-bar">
      <span class="label-cap">WebAuthn Challenge Digest (SHA-256)</span>
      <code class="mono digest-value" data-testid="root-digest">${esc(prepared.digest)}</code>
    </div>
    <details class="canon-details">
      <summary>3. Exact Canonical Request Bytes (${prepared.canonical.length} bytes)</summary>
      <pre class="code-box mono" data-testid="canonical-bytes">${esc(prepared.canonical)}</pre>
    </details>
  `;
}

export interface AttenuationPreviewInput {
  readonly parentScopes: ReadonlyArray<string>;
  readonly parentDepth: number;
  readonly parentUses: number;
  readonly parentExp: number;
  readonly childScopes: ReadonlyArray<string>;
  readonly childDepth: number;
  readonly childUses: number;
  readonly childExp: number;
}

/** Render live `narrows()` + monotonicity evaluation before signing a child delegation hop. */
export function renderNarrowsPreview(input: AttenuationPreviewInput): { readonly ok: boolean; readonly html: string } {
  const scopesOk = narrowsAll(input.parentScopes, input.childScopes);
  const depthOk = input.parentDepth > 0 && input.childDepth >= 0 && input.childDepth < input.parentDepth;
  const usesOk = input.childUses >= 1 && input.childUses <= input.parentUses;
  const expOk = input.childExp <= input.parentExp && input.childExp > Math.floor(Date.now() / 1000);
  const ok = scopesOk && depthOk && usesOk && expOk;

  const badge = ok
    ? `<span class="pill pill-ok" data-testid="narrows-status">NARROWED · VALID</span>`
    : `<span class="pill pill-err" data-testid="narrows-status">WIDENED · REFUSED</span>`;

  const row = (pass: boolean, label: string, detail: string) =>
    `<li><span class="${pass ? "txt-ok" : "txt-err"}">${pass ? "PASS" : "FAIL"}</span> <strong>${esc(label)}</strong> — <span class="mono">${esc(detail)}</span></li>`;

  const sentences = input.childScopes
    .map((s) => describeMandateScope(s) ?? `Unregistered: ${s}`)
    .map((line) => `<div class="small muted">→ ${esc(line)}</div>`)
    .join("");

  const html = `
    <div class="row-between">
      <div><strong>Live <code>narrows()</code> Evaluation</strong>${sentences}</div>
      ${badge}
    </div>
    <ul class="check-list">
      ${row(scopesOk, "narrowsAll(parent, child)", scopesOk ? "every child scope covered by a parent scope" : "child widens or escapes parent scope lattice")}
      ${row(depthOk, "max_depth", `child ${input.childDepth} < parent ${input.parentDepth}`)}
      ${row(usesOk, "max_uses", `child ${input.childUses} <= parent ${input.parentUses}`)}
      ${row(expOk, "exp", `child ${formatIso(input.childExp)} <= parent ${formatIso(input.parentExp)}`)}
    </ul>
  `;
  return { ok, html };
}

/** Render the cryptographic verification result (checks, error code, chain timeline, timing). */
export function renderVerifyResultHtml(
  result: VerifyOfflineProofResult,
  elapsedMs: number,
  tamperNote: string | null,
  keyMode?: KeyMode,
): string {
  const checksHtml = renderCheckList(result.checks);
  const timing = `${elapsedMs.toFixed(2)} ms · 0 network calls`;
  const simBanner =
    keyMode === "simulated"
      ? `<p class="sim-banner" data-testid="sim-warning-banner"><strong>SIMULATED SOFTWARE KEY (DEMO ONLY):</strong> Signed with an ephemeral in-memory P-256 WebCrypto key instead of hardware Touch ID / YubiKey.</p>`
      : "";

  if (!result.ok) {
    return `
      <div class="verdict-banner verdict-fail" data-testid="verify-banner">
        <div>
          <div class="verdict-title" data-testid="verify-status">REJECTED BY WEBCRYPTO</div>
          <div class="mono small" data-testid="verify-code">code: ${esc(result.code)}</div>
        </div>
        <span class="mono small muted tabular">${esc(timing)}</span>
      </div>
      ${simBanner}
      ${tamperNote ? `<p class="tamper-note">${esc(tamperNote)}</p>` : ""}
      <p class="small">${esc(result.detail)}</p>
      <ul class="check-list">${checksHtml}</ul>
    `;
  }

  const rootBadge =
    keyMode === "simulated"
      ? `<span class="pill pill-warn">ROOT · SIMULATED KEY</span>`
      : `<span class="pill pill-sky">ROOT · PASSKEY</span>`;

  const hopsHtml = [
    `<div class="hop-card">
      <div class="row-between">${rootBadge}<span class="mono small tabular">depth=${result.root.max_depth} · uses=${result.root.max_uses}</span></div>
      <div class="mono small">${result.root.scopes.map((s) => esc(s)).join("<br/>")}</div>
      <div class="mono tiny muted">root_digest: ${esc(result.rootDigest)}</div>
    </div>`,
    ...result.links.map((link, idx) => `
      <div class="hop-arrow">↓ attenuated ES256 JWS (hop ${idx + 1})</div>
      <div class="hop-card">
        <div class="row-between"><span class="pill pill-ok">LINK ${idx + 1} · cnf.jwk</span><span class="mono small tabular">depth=${link.max_depth} · uses=${link.max_uses}</span></div>
        <div class="mono small">${link.scopes.map((s) => esc(s)).join("<br/>")}</div>
        <div class="mono tiny muted">parent_digest: ${esc(link.parent_digest)}</div>
      </div>`),
  ].join("");

  return `
    <div class="verdict-banner verdict-pass" data-testid="verify-banner">
      <div>
        <div class="verdict-title" data-testid="verify-status">VERIFIED OFFLINE</div>
        <div class="mono small tabular" data-testid="verify-summary">depth=${result.depth} · chain_digest=${esc(result.chainDigest.slice(0, 18))}…${result.coveredBy ? ` · covered` : ""}</div>
      </div>
      <span class="mono small muted tabular">${esc(timing)}</span>
    </div>
    ${simBanner}
    <div class="chain-stack" data-testid="chain-view">${hopsHtml}</div>
    <ul class="check-list">${checksHtml}</ul>
  `;
}

/** Render verification results for legacy `mandate-offline-proof@1` bundles. */
export function renderLegacyResultHtml(result: VerifyAttestationResult, elapsedMs: number): string {
  const checksHtml = renderCheckList(result.checks);
  const timing = `${elapsedMs.toFixed(2)} ms · 0 network calls`;
  if (!result.ok) {
    return `
      <div class="verdict-banner verdict-fail" data-testid="standalone-banner">
        <div>
          <div class="verdict-title" data-testid="standalone-status">REJECTED (${esc(result.code)})</div>
          <div class="small">${esc(result.detail)}</div>
        </div>
        <span class="mono small muted tabular">${esc(timing)}</span>
      </div>
      <ul class="check-list">${checksHtml}</ul>
    `;
  }
  return `
    <div class="verdict-banner verdict-pass" data-testid="standalone-banner">
      <div>
        <div class="verdict-title" data-testid="standalone-status">VERIFIED OFFLINE (legacy mandate-offline-proof@1)</div>
        <div class="small">${esc(String(result.rootPayload.statement ?? "Verified attestation"))}</div>
      </div>
      <span class="mono small muted tabular">${esc(timing)}</span>
    </div>
    <ul class="check-list">${checksHtml}</ul>
  `;
}

function renderCheckList(checks: ReadonlyArray<VerifyCheck>): string {
  return checks
    .map(
      (c) =>
        `<li><span class="${c.ok ? "txt-ok" : "txt-err"}">${c.ok ? "PASS" : "FAIL"}</span> <code class="mono">${esc(c.name)}</code> — <span class="muted">${esc(c.detail)}</span></li>`,
    )
    .join("");
}

/** Render an escaped JSON parse error card for the standalone verifier. */
export function renderInvalidJsonHtml(message: string): string {
  return `<div class="verdict-banner verdict-fail" data-testid="standalone-banner"><div class="verdict-title" data-testid="standalone-status">INVALID JSON</div><div class="small">${esc(message)}</div></div>`;
}
