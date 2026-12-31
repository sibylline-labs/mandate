# @sibylline-labs/mandate

Zero-dependency, pure WebCrypto implementation of **Mandate Spec v1** — passkey-signed, monotonically attenuating cryptographic authority for AI agents and agent browsers.

Runs identically in Node.js (`>= 20`), Bun, Cloudflare Workers (`workerd` without `nodejs_compat`), and browsers.

- **Zero runtime dependencies** (`"dependencies": {}`)
- **Tier 1 offline verifier**: WebAuthn ES256 (`UP=1`, `UV=1`, `rpIdHash`) + chained `cnf.jwk` ES256 JWS links + attenuation
- **Enrolled root keys**: `verifyOfflineProof` and `verifyHttpRequest` refuse a root that was not signed by one of your `enrolledRootKeys` (`root_key_not_enrolled`). With none configured they refuse every root, unless you set `allowUnenrolledRoot: true`. CLI: `--enrolled-key <pub-jwk.json>` or `--allow-unenrolled-root`
- **HTTP Request Proof-of-Possession (`signHttpRequest` / `verifyHttpRequest`)**: ES256 `mandate-pop+jws` binding `method`, `origin`, `path`, `query`, `body_sha256`, `iat`, `jti`, and `chain_digest` against leaf `cnf.jwk` + pluggable `ReplayStore`
- **6-type `narrows()` lattice & split registries**: `CORE_MANDATE_REGISTRY` (open-standard agent/browser/HTTP/exec/tool/file/git verbs), `GOVERNANCE_MANDATE_REGISTRY` (workflow preset), and backwards-compatible `MANDATE_REGISTRY`
- **Tier 2 online support**: JWKS `MandateStamp` verifier, Fetch HTTP client, and in-memory reference authority (`@sibylline-labs/mandate/testing`)
- **Spend holds (`createSpendLedger`)**: reserve / capture / release / expire against a cumulative cap on every hop, atomic in memory or in a SQLite Durable Object
- **Wake events**: queue records for a signed request or a revoked mandate, so durable workflows need not poll
- **Thin CLI (`npx @sibylline-labs/mandate`)**: `verify`, `inspect`, `attenuate`, `exec` (with `argv_sha256` pinning)

Try live with Touch ID: https://docs.sibylline.group/mandate/playground/

Full specification, threat model, golden test vectors, and examples: https://github.com/sibylline-labs/mandate
