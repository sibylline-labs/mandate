# Mandate Passkey Playground

Zero-backend interactive WebAuthn Passkey Playground powered by `@sibylline-labs/mandate` pure WebCrypto.

## What You Can Try

1. **Enrol & Sign Root Mandate (WYSIWYS)**: Enrol a local ES256 (P-256) passkey via Touch ID / YubiKey, inspect the plain-English scope sentences, grant diff, canonical request bytes, and SHA-256 WebAuthn challenge digest, then sign a `mandate-proof@1` bundle (`UP=1`, `UV=1`).
2. **Live Attenuation (`narrows()`)**: Narrow scopes, `max_depth`, `max_uses`, and `exp` in real time using the 6-type containment lattice (`int`, `timestamp`, `set`, `level`, `enum`, `ref`), attempt widening to see `widened` refusals, and sign chained `mandate-link+jws` hops with ephemeral WebCrypto `cnf.jwk` keys.
3. **Tamper Lab**: Flip 1 byte in `root.request.scopes`, `root.webauthn.signature`, `authenticatorData` (`UV` flag), or a child link JWS and watch pure browser WebCrypto reject it in `< 1 ms`.
4. **Export & Standalone Verifier**: Download or copy `mandate-proof.json` for `npx mandate verify`, or paste any `mandate-proof@1` or legacy `mandate-offline-proof@1` bundle into the **Verify Any Proof** tab with zero network requests.

## Run Locally

WebAuthn requires a secure context (`https://` or `http://localhost`):

```bash
bun run build:playground
bun run playground:dev
# Open http://localhost:4173/
```

## Run Virtual WebAuthn Browser E2E

```bash
bun run test:playground-e2e
```
