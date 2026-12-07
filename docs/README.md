# Mandate Documentation

- [Architecture & Wire Specification](ARCHITECTURE.md) — canonical JSON, WebAuthn root challenge, scope grammar, `narrows()` 6-type lattice, Tier 1 offline chains, Tier 2 online authority protocol, and Executor/MCP middleware contracts.
- [Tier 2 Online Authority OpenAPI 3.1 Spec](openapi/mandate-v1.yaml) — machine-readable OpenAPI 3.1 specification for `/v1/mandates/*` and `/.well-known/jwks.json`.
- [Error Codes Reference](ERRORS.md) — every stable error and refusal code returned by offline verification, stamp verification, online authorities, middleware, and the CLI.
- [Source Layout](dev/LAYOUT.md) — annotated directory map, runtime planes, and static verification gates.
- [Interactive Touch ID Passkey Playground](../playground/README.md) — zero-backend browser WebAuthn ceremony, live `narrows()` attenuation, 1-byte tamper lab, and standalone offline proof verifier.
- [Mandate for Executor Example App](../examples/executor-app/README.md) — deployable Executor app with React 19 passkey UI, SQLite audit log, and worked `review-refunds` / `github-merge` demos.
- [Golden Test Vectors](../vectors/README.md) — language-agnostic JSON conformance suite for cross-implementation verification.
