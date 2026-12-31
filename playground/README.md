# Mandate Passkey & Edge PoP Playground

Zero-backend interactive WebAuthn Passkey & HTTP Proof-of-Possession Playground powered by `@sibylline-labs/mandate` pure WebCrypto.

Live hosted instance: **https://docs.sibylline.group/mandate/playground/**

## What You Can Try

1. **Enrol & Sign Root Mandate (WYSIWYS)**: Enrol a local ES256 (P-256) passkey via Touch ID / YubiKey (with Relying Party ID automatically bound to `window.location.hostname || "localhost"`), or select the clearly badged **Simulated Software Key** fallback on non-biometric devices. Inspect the plain-English scope sentences, grant diff, canonical request bytes, and SHA-256 WebAuthn challenge digest, then sign a `mandate-proof@1` bundle (`UP=1`, `UV=1`).
2. **Live Attenuation (`narrows()`)**: Narrow scopes, `max_depth`, `max_uses`, and `exp` in real time using the 6-type containment lattice (`int`, `timestamp`, `set`, `level`, `enum`, `ref`), attempt widening to see `widened` refusals, and sign chained `mandate-link+jws` hops with ephemeral WebCrypto `cnf.jwk` keys.
3. **Tamper Lab**: Flip 1 byte in `root.request.scopes`, `root.webauthn.signature`, `authenticatorData` (`UV` flag), or a child link JWS and watch pure browser WebCrypto reject it in `< 1 ms`.
4. **Edge HTTP Request & PoP Verifier**: Exercise `signHttpRequest()` + `verifyHttpRequest()` + `createMemoryReplayStore()` live with five one-click tests (**Authorized GET**, **Replay on Different Path**, **Stolen Proof Without Key**, **Flip 1 Byte in PoP**, and **Replay Same `jti`**) showing real `< 1 ms` WebCrypto latency.
5. **Export & Standalone Verifier**: Download or copy `mandate-proof.json` for `npx @sibylline-labs/mandate verify`, or paste any `mandate-proof@1` or legacy `mandate-offline-proof@1` bundle into the **Verify Any Proof** tab with zero network requests. That tab accepts any passkey, because it only explains a proof. Step 01's own verifier accepts only the passkey enrolled on the page, and the CLI needs `--enrolled-key <pub-jwk.json>` or `--allow-unenrolled-root`.

## Run Locally

WebAuthn requires a secure context (`https://` or `http://localhost`):

```bash
bun run build:playground
bun run playground:dev
# Open http://localhost:4173/
```

All asset paths (`./tokens.css`, `./style.css`, `./dist/playground.js`) are relative, so the directory can be hosted statically at any subpath such as `/mandate/playground/`.

## Run Virtual WebAuthn Browser E2E

```bash
bun run test:playground-e2e
```
