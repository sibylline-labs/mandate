# Mandate Documentation

- [Architecture & Wire Specification](ARCHITECTURE.md) — canonical JSON, WebAuthn root challenge, scope grammar, `narrows()` 6-type lattice, Tier 1 offline chains, HTTP Request PoP (`mandate-pop+jws`), Tier 2 online authority protocol, and Executor/MCP middleware contracts.
- [Threat Model & Security Analysis](THREAT-MODEL.md) — adversary model, proof theft/replay/phishing/prompt-injection analysis, Tier 1 vs. Tier 2 revocation boundaries, and honest comparison against API keys, OAuth 2.0/OBO+DPoP, RFC 9421 Web Bot Auth, and UCAN/Biscuit/Macaroons.
- [Tier 2 Online Authority OpenAPI 3.1 Spec](openapi/mandate-v1.yaml) — machine-readable OpenAPI 3.1 specification for `/v1/mandates/*` and `/.well-known/jwks.json`.
- [Error Codes Reference](ERRORS.md) — every stable error and refusal code returned by offline verification, HTTP PoP verification, stamp verification, online authorities, middleware, and the CLI.
- [Source Layout](dev/LAYOUT.md) — annotated directory map, runtime planes, and static verification gates.
- [Interactive Touch ID Passkey Playground](../playground/README.md) — zero-backend browser WebAuthn ceremony, live `narrows()` attenuation, Edge HTTP PoP verifier, 1-byte tamper lab, and standalone offline proof verifier.
- [Standalone Edge Agent Auth & Browser PoP Quickstart](../examples/edge-agent-auth/README.md) — zero-dep Fetch / Cloudflare Worker edge verifier demonstrating Agent Browser HTTP PoP (`< 1 ms`) and anti-fraud refusals.
- [Mandate for Executor Example App](../examples/executor-app/README.md) — deployable Executor app with React 19 passkey UI, SQLite audit log, and worked `review-refunds` / `github-merge` demos.
- [Self-Hosted Authority on Cloudflare (Alchemy)](../examples/cloudflare-alchemy/README.md) — single-tenant Tier 2 authority and JWKS on one Worker and one SQLite Durable Object: attenuation, atomic idempotent spend caps, cascade revocation.
- [Standalone Executor Refunds Quickstart](../examples/executor-refunds/README.md) — `< 5`-minute zero-account Node quickstart for `@sibylline-labs/mandate-executor/core` (Tier 1 offline + Tier 2 online).
- [Standalone MCP Gateway Quickstart](../examples/mcp-gateway/README.md) — `< 5`-minute zero-account local HTTP MCP JSON-RPC 2.0 gateway using `@sibylline-labs/mandate-mcp`.
- [Standalone Git Commit & Push Guard Quickstart](../examples/git-commit-guard/README.md) — `< 5`-minute zero-account git `pre-push` hook and `mandate exec` `argv_sha256` pinning demo.
- [Standalone Payment Rails Quickstart (Crossmint & AgentCard)](../examples/payment-rails/README.md) — zero-account mock dry-run and live-credentials quickstart for `@sibylline-labs/mandate-payments` (multi-hop caps, `X-Mandate-Pop`, `Idempotency-Key`, and cascade revocation).
- [Attack Lab CLI](../packages/lab/README.md) — `bunx @sibylline-labs/mandate-lab` replays five protocol failures in AP2 v0.2 and Verifiable Intent v0.1 with pinned citations and concessions, then runs Mandate on the same inputs.
- [Golden Test Vectors](../vectors/README.md) — language-agnostic JSON conformance suite for cross-implementation verification.
