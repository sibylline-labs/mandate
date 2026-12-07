# @sibylline-labs/mandate

Zero-dependency, pure WebCrypto implementation of **Mandate Spec v1** — passkey-signed, monotonically attenuating cryptographic authority for AI agents.

Runs identically in Node.js (`>= 20`), Bun, Cloudflare Workers (`workerd`), and browsers.

- **Zero runtime dependencies** (`"dependencies": {}`)
- **Tier 1 offline verifier**: WebAuthn ES256 (`UP=1`, `UV=1`, `rpIdHash`) + chained `cnf.jwk` ES256 JWS links + attenuation
- **6-type `narrows()` lattice**: `int`, `timestamp`, `set`, `level`, `enum`, and pluggable `ref` (`linear:`, `github:`, `url:`, `path:`, custom)
- **Tier 2 online support**: JWKS `MandateStamp` verifier, Fetch HTTP client, and in-memory reference authority (`@sibylline-labs/mandate/testing`)
- **Thin CLI**: `mandate verify`, `mandate inspect`, `mandate attenuate`, `mandate exec` (with `argv_sha256` pinning)

Full specification, golden test vectors, and contributor docs: https://github.com/sibylline-labs/mandate
