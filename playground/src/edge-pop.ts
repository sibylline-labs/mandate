/**
 * Interactive Edge HTTP Request & Proof-of-Possession (`mandate-pop+jws`) panel.
 *
 * Runs real `signHttpRequest()` + `verifyHttpRequest()` + `createMemoryReplayStore()`
 * in pure browser WebCrypto with < 1 ms latency readouts.
 */

import {
  base64UrlDecode,
  base64UrlEncode,
  createMemoryReplayStore,
  MANDATE_POP_HEADER,
  MANDATE_PROOF_HEADER,
  signHttpRequest,
  verifyHttpRequest,
  type HttpRequestLike,
  type MandateOfflineProof,
  type MemoryReplayStore,
  type P256PublicJwk,
  type SignedHttpRequest,
  type VerifyHttpRequestResult,
} from "@sibylline-labs/mandate";
import type { EphemeralHolderKey } from "./webauthn.js";

export type EdgePopScenario =
  | "authorized-get"
  | "replay-diff-path"
  | "stolen-no-key"
  | "flip-pop-byte"
  | "replay-same-jti";

export interface EdgePopRunContext {
  readonly proof: MandateOfflineProof;
  readonly holder: EphemeralHolderKey;
  readonly rpId: string;
  /** Exact WebAuthn origin the root passkey assertion must have been signed on. */
  readonly origin: string;
  /** The passkeys enrolled on this page. */
  readonly enrolledRootKeys: ReadonlyArray<P256PublicJwk>;
  readonly targetUrl: string;
  readonly altPathUrl: string;
}

export interface EdgePopOutcome {
  readonly scenario: EdgePopScenario;
  readonly label: string;
  readonly targetUrl: string;
  readonly elapsedMs: number;
  readonly result: VerifyHttpRequestResult;
  readonly signed: SignedHttpRequest | null;
}

function esc(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function flipPopSignatureByte(jws: string): string {
  const parts = jws.split(".");
  if (parts.length !== 3) throw new Error("Expected compact 3-part JWS");
  const bytes = base64UrlDecode(parts[2]!);
  if (!bytes || bytes.length === 0) throw new Error("Invalid PoP signature bytes");
  const mutated = new Uint8Array(bytes);
  mutated[0] = mutated[0]! ^ 0x01;
  parts[2] = base64UrlEncode(mutated);
  return parts.join(".");
}

export class EdgePopController {
  private readonly replayStore: MemoryReplayStore = createMemoryReplayStore();
  private lastAccepted: { readonly url: string; readonly signed: SignedHttpRequest } | null = null;

  reset(): void {
    this.replayStore.clear();
    this.lastAccepted = null;
  }

  private verify(request: HttpRequestLike, ctx: EdgePopRunContext): Promise<VerifyHttpRequestResult> {
    return verifyHttpRequest(request, {
      expectedRpId: ctx.rpId,
      expectedWebAuthnOrigin: ctx.origin,
      enrolledRootKeys: ctx.enrolledRootKeys,
      replayStore: this.replayStore,
    });
  }

  async run(scenario: EdgePopScenario, ctx: EdgePopRunContext): Promise<EdgePopOutcome> {
    if (scenario === "authorized-get") {
      const signed = await signHttpRequest(
        { method: "GET", url: ctx.targetUrl },
        ctx.proof,
        ctx.holder.privateKey,
      );
      const t0 = performance.now();
      const result = await this.verify(
        { method: "GET", url: ctx.targetUrl, headers: signed.headers },
        ctx,
      );
      const elapsedMs = performance.now() - t0;
      if (result.ok) {
        this.lastAccepted = { url: ctx.targetUrl, signed };
      }
      return {
        scenario,
        label: "Authorized Agent Browser GET (leaf cnf.jwk ES256 PoP)",
        targetUrl: ctx.targetUrl,
        elapsedMs,
        result,
        signed,
      };
    }

    if (scenario === "replay-diff-path") {
      const signed = await signHttpRequest(
        { method: "GET", url: ctx.targetUrl },
        ctx.proof,
        ctx.holder.privateKey,
      );
      const t0 = performance.now();
      const result = await this.verify(
        { method: "GET", url: ctx.altPathUrl, headers: signed.headers },
        ctx,
      );
      return {
        scenario,
        label: `Replay signed PoP on different path (${new URL(ctx.altPathUrl).pathname})`,
        targetUrl: ctx.altPathUrl,
        elapsedMs: performance.now() - t0,
        result,
        signed,
      };
    }

    if (scenario === "stolen-no-key") {
      const signed = await signHttpRequest(
        { method: "GET", url: ctx.targetUrl },
        ctx.proof,
        ctx.holder.privateKey,
      );
      const t0 = performance.now();
      const result = await this.verify(
        { method: "GET", url: ctx.targetUrl, headers: { [MANDATE_PROOF_HEADER]: signed.proofHeader } },
        ctx,
      );
      return {
        scenario,
        label: "Stolen X-Mandate-Proof presented without leaf cnf.jwk PoP",
        targetUrl: ctx.targetUrl,
        elapsedMs: performance.now() - t0,
        result,
        signed: null,
      };
    }

    if (scenario === "flip-pop-byte") {
      const signed = await signHttpRequest(
        { method: "GET", url: ctx.targetUrl },
        ctx.proof,
        ctx.holder.privateKey,
      );
      const mutatedPop = flipPopSignatureByte(signed.pop);
      const t0 = performance.now();
      const result = await this.verify(
        {
          method: "GET",
          url: ctx.targetUrl,
          headers: {
            [MANDATE_PROOF_HEADER]: signed.proofHeader,
            [MANDATE_POP_HEADER]: mutatedPop,
          },
        },
        ctx,
      );
      return {
        scenario,
        label: "Flipped 1 bit in X-Mandate-Pop ES256 signature segment",
        targetUrl: ctx.targetUrl,
        elapsedMs: performance.now() - t0,
        result,
        signed,
      };
    }

    // replay-same-jti: if no accepted request exists yet, send once and then replay immediately
    let replayTarget = this.lastAccepted;
    if (!replayTarget) {
      const fresh = await this.run("authorized-get", ctx);
      if (fresh.signed) {
        replayTarget = { url: ctx.targetUrl, signed: fresh.signed };
      }
    }
    if (!replayTarget) {
      throw new Error("Sign a proof covering the Edge URL first to test jti replay.");
    }
    const t0 = performance.now();
    const result = await this.verify(
      { method: "GET", url: replayTarget.url, headers: replayTarget.signed.headers },
      ctx,
    );
    return {
      scenario,
      label: `Replayed exact X-Mandate-Pop (duplicate jti=${replayTarget.signed.payload.jti})`,
      targetUrl: replayTarget.url,
      elapsedMs: performance.now() - t0,
      result,
      signed: replayTarget.signed,
    };
  }
}

/** Render the Edge HTTP PoP verification verdict, latency, checks, and JWS payload. */
export function renderEdgePopResultHtml(outcome: EdgePopOutcome): string {
  const timing = `${outcome.elapsedMs.toFixed(2)} ms · Edge WebCrypto`;
  const checksHtml = outcome.result.checks
    .slice(-5)
    .map(
      (c) =>
        `<li><span class="${c.ok ? "txt-ok" : "txt-err"}">${c.ok ? "PASS" : "FAIL"}</span> <code class="mono">${esc(c.name)}</code> — <span class="muted">${esc(c.detail)}</span></li>`,
    )
    .join("");

  const popPayloadBox = outcome.signed
    ? `<details class="canon-details">
        <summary>Inspect <code>mandate-pop+jws</code> Payload &amp; Wire Headers</summary>
        <pre class="code-box mono">${esc(JSON.stringify(outcome.signed.payload, null, 2))}</pre>
      </details>`
    : "";

  if (!outcome.result.ok) {
    const httpStatus = outcome.result.code === "not_covered" ? "403" : "401";
    return `
      <div class="verdict-banner verdict-fail" data-testid="pop-banner">
        <div>
          <div class="verdict-title" data-testid="pop-status">EDGE REFUSED (${httpStatus})</div>
          <div class="mono small" data-testid="pop-code">code: ${esc(outcome.result.code)}</div>
        </div>
        <span class="mono small muted tabular">${esc(timing)}</span>
      </div>
      <p class="small"><strong>${esc(outcome.label)}</strong></p>
      <p class="small muted">${esc(outcome.result.detail)}</p>
      <ul class="check-list">${checksHtml}</ul>
      ${popPayloadBox}
    `;
  }

  return `
    <div class="verdict-banner verdict-pass" data-testid="pop-banner">
      <div>
        <div class="verdict-title" data-testid="pop-status">EDGE ALLOWED (200)</div>
        <div class="mono small" data-testid="pop-code">jti=${esc(outcome.result.pop.jti)} · depth=${outcome.result.depth}</div>
      </div>
      <span class="mono small muted tabular">${esc(timing)}</span>
    </div>
    <p class="small"><strong>${esc(outcome.label)}</strong></p>
    <div class="mono tiny muted">covered_by: ${esc(outcome.result.coveredBy ?? "custom")}</div>
    <ul class="check-list">${checksHtml}</ul>
    ${popPayloadBox}
  `;
}
