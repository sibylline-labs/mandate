# Mandate Documentation

- [Architecture & Wire Specification](ARCHITECTURE.md) — canonical JSON, WebAuthn root challenge, scope grammar, `narrows()` 6-type lattice, Tier 1 offline chains, Tier 2 online authority protocol, and Executor/MCP middleware contracts.
- [Error Codes Reference](ERRORS.md) — every stable error and refusal code returned by offline verification, stamp verification, online authorities, middleware, and the CLI.
- [Source Layout](dev/LAYOUT.md) — annotated directory map, runtime planes, and static verification gates.
- [Mandate for Executor Example App](../examples/executor-app/README.md) — deployable Executor app with React 19 passkey UI, SQLite audit log, and worked `review-refunds` / `github-merge` demos.
- [Golden Test Vectors](../vectors/README.md) — language-agnostic JSON conformance suite for cross-implementation verification.
