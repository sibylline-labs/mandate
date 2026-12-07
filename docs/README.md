# Mandate Documentation

- [Architecture & Wire Specification](ARCHITECTURE.md) — canonical JSON, WebAuthn root challenge, scope grammar, `narrows()` 6-type lattice, Tier 1 offline chains, Tier 2 online authority protocol, and Executor/MCP middleware contracts.
- [Tier 2 Online Authority OpenAPI 3.1 Spec](openapi/mandate-v1.yaml) — machine-readable OpenAPI 3.1 specification for `/v1/mandates/*` and `/.well-known/jwks.json`.
- [Error Codes Reference](ERRORS.md) — every stable error and refusal code returned by offline verification, stamp verification, online authorities, middleware, and the CLI.
- [Source Layout](dev/LAYOUT.md) — annotated directory map, runtime planes, and static verification gates.
- [Interactive Touch ID Passkey Playground](../playground/README.md) — zero-backend browser WebAuthn ceremony, live `narrows()` attenuation, 1-byte tamper lab, and standalone offline proof verifier.
- [Mandate for Executor Example App](../examples/executor-app/README.md) — deployable Executor app with React 19 passkey UI, SQLite audit log, and worked `review-refunds` / `github-merge` demos.
- [Standalone Executor Refunds Quickstart](../examples/executor-refunds/README.md) — `< 5`-minute zero-account Node quickstart for `@sibylline-labs/mandate-executor/core` (Tier 1 offline + Tier 2 online).
- [Standalone MCP Gateway Quickstart](../examples/mcp-gateway/README.md) — `< 5`-minute zero-account local HTTP MCP JSON-RPC 2.0 gateway using `@sibylline-labs/mandate-mcp`.
- [Standalone Git Commit & Push Guard Quickstart](../examples/git-commit-guard/README.md) — `< 5`-minute zero-account git `pre-push` hook and `mandate exec` `argv_sha256` pinning demo.
- [Upstream Executor Native Approval RFC](UPSTREAM-EXECUTOR-RFC.md) — technical RFC and MIT reference patch proposing `elicitation_mode=mandate` for `UsefulSoftwareCo/executor`.
- [Golden Test Vectors](../vectors/README.md) — language-agnostic JSON conformance suite for cross-implementation verification.
