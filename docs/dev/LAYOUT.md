# Source Layout

Annotated directory layout of `sibylline-labs/mandate`.

```text
package.json                        # Root Bun/npm workspace scripts & devDependencies
eris.config.ts                      # CI gates and source paths, read as text
pragma.ts                           # Architecture rules; each packages/*/pragma.ts declares its package
REVIEW.md                           # Review criteria for pull requests
.claude/surfaces.yml                # Security-critical paths a pull request is checked against
packages/core/
├── package.json                    # @sibylline-labs/mandate ("dependencies": {})
├── tsconfig.json                   # Full package ESM build -> dist/ (.js + .d.ts)
├── tsconfig.core.json              # WebCrypto-only type check ("types": []) over src/core & src/testing
├── LICENSE                         # MIT license shipped in npm tarball
├── README.md                       # npm package README
└── src/
    ├── index.ts                    # Main package barrel export
    ├── core/                       # Plane 1: pure ES2022 + WebCrypto + Fetch (zero node:* imports)
    │   ├── encoding/               #   canonicalJson, base64url/hex/utf8, Crockford ULID
    │   ├── crypto/                 #   SHA-256, argv_sha256, ASN.1 DER <-> P1363, P-256 JWK, ES256 JWS, WebAuthn
    │   ├── errors/                 #   closed refusal/error code sets, secret redaction
    │   ├── scope/                  #   bearer handles, dual-scheme grammar, 6-type ref/narrows lattice, CORE/GOVERNANCE registries
    │   ├── claims/                 #   wire types, digest helpers, runtime validators over unknown
    │   ├── offline/                #   Tier 1 mandate-proof@1 verifier, enrolled root keys, attenuator, legacy bundle verifier
    │   ├── http/                   #   HTTP Request PoP (signHttpRequest, verifyHttpRequest, createMemoryReplayStore)
    │   ├── online/                 #   Tier 2 JWKS MandateStamp verifier + Fetch Authority HTTP client
    │   ├── spend/                  #   cumulative spend holds: planner, atomic ledger, memory & Durable Object SQLite stores
    │   └── events/                 #   sign/revoke wake records for a queue + their parser
    ├── testing/                    # Plane 2: pure WebCrypto test/reference helpers (@sibylline-labs/mandate/testing)
    │   ├── memory-authority.ts     #   in-memory single-tenant Authority with narrows() & synchronous holder locks
    │   ├── memory-spend.ts         #   handle-bound reserve/capture/release doors over the spend ledger
    │   ├── soft-authenticator.ts   #   pure WebCrypto P-256 WebAuthn assertion generator for tests/vectors
    │   └── index.ts
    └── cli/                        # Plane 3: thin Node/Bun CLI (only plane allowed to import node:*)
        ├── bin.ts                  #   #!/usr/bin/env node executable entry
        ├── main.ts                 #   command router & redacted error formatting
        ├── args.ts                 #   zero-dep argv parser
        ├── root-keys.ts            #   --enrolled-key / --allow-unenrolled-root policy flags
        ├── format.ts               #   human & JSON output formatting
        └── commands/               #   verify, inspect, attenuate, exec (argv_sha256 pinning)
packages/executor/                  # @sibylline-labs/mandate-executor ("dependencies": {}, peer apps)
├── package.json                    # exports "." (apps adapter) and "./core" (pure WebCrypto/Fetch)
├── tsconfig.json                   # Full package ESM build -> dist/ (.js + .d.ts)
├── tsconfig.core.json              # Pure WebCrypto check ("types": []) over core.ts graph
└── src/
    ├── index.ts                    # Main barrel (re-exports core + apps adapter)
    ├── core.ts                     # Zero-apps barrel (verifier, approval, credential, guard)
    ├── types.ts                    # Closed EXECUTOR_DENIAL_CODES & verifier/approval contracts
    ├── credential.ts               # Credential parsing, extraction, transport-field stripping
    ├── offline-uses.ts             # Bounded per-hop max_uses counters for offline chains
    ├── verifier.ts                 # Lazy Tier 1 offline + Tier 2 online + JWKS + sign_url verifier
    ├── approval.ts                 # Approval<Input>, policy picker, and inline guardMandateHandler
    └── apps-adapter.ts             # withMandateApprovals & withMandateApproval over apps
packages/mcp/                       # @sibylline-labs/mandate-mcp ("dependencies": {})
├── package.json                    # Pure WebCrypto/Fetch MCP JSON-RPC & HTTP gateway middleware
├── tsconfig.json                   # Full package ESM build -> dist/ (.js + .d.ts)
├── tsconfig.core.json              # Pure WebCrypto check ("types": [])
└── src/
    ├── index.ts                    # Main barrel export
    ├── types.ts                    # Closed MCP_DENIAL_CODES & JSON-RPC/MCP middleware types
    ├── extract.ts                  # _meta.mandate & X-Mandate* extraction + size/bearer bounds
    ├── offline-uses.ts             # Bounded per-hop max_uses counters for offline chains
    ├── verify.ts                   # Lazy Tier 1 offline + Tier 2 online + JWKS + sign_url engine
    ├── response.ts                 # Structured mandate_required tool-error & JSON-RPC formatters
    └── middleware.ts               # handleToolCall, handleJsonRpc, wrapFetchHandler, wrapToolHandler
packages/payments/                  # @sibylline-labs/mandate-payments ("dependencies": {})
├── package.json                    # Pure WebCrypto/Fetch payment-rail adapters (Crossmint & AgentCard)
├── tsconfig.json                   # Full package ESM build -> dist/ (.js + .d.ts)
├── tsconfig.core.json              # Pure WebCrypto check ("types": [])
└── src/
    ├── index.ts                    # Main barrel export
    ├── types.ts                    # Closed PAYMENT_ERROR_CODES & gate/store/adapter contracts
    ├── scopes.ts                   # PAYMENT_MANDATE_REGISTRY (payments:spend), minor units, Crossmint descriptions
    ├── redact.ts                   # PCI card-material, JWT, API-key, and Mandate bearer redaction
    ├── rs256.ts                    # Pure-WebCrypto RS256 JWKS custom JWT auth provider
    ├── store.ts                    # Lazy in-memory PaymentStateStore & write-first IdempotencyStore
    ├── http-util.ts                # Shared HTTPS-enforcing Fetch transport & redacted error parsing
    ├── gate-hops.ts                # Per-hop spend caps and max_uses of an offline chain, keyed by hop digest
    ├── gate-online.ts              # Tier 2 online verification: line proof, checks before `use`, hop budgets
    ├── gate-verify.ts              # Tier 1 offline/HTTP PoP verification, shared denial and context shapes
    ├── gate.ts                     # Unified createPaymentMandateGate, cumulative caps & cascade revoke
    ├── crossmint-types.ts          # Crossmint Agent Cards & Agent Checkouts contracts
    ├── crossmint-checkouts.ts      # Crossmint Agent Checkouts lifecycle operations
    ├── crossmint.ts                # Crossmint order intents, credentials & cascade cancel adapter
    ├── agentcard-types.ts          # AgentCard /api/v2 virtual-card adapter contracts
    ├── agentcard-oauth.ts          # AgentCard OAuth2 client-credentials provider (1h JWT cache + single-flight)
    ├── agentcard-parse.ts          # AgentCard /api/v2 wire parsers and snake_case serializers
    ├── agentcard-ops.ts            # AgentCard /api/v2 read, company-wallet, and sandbox helpers
    ├── agentcard.ts                # AgentCard issueCard, collectPendingCard, closeCard & cascade cancel adapter
    ├── card-types.ts               # JIT card authorizer contracts, including the SpendHoldStore seam
    ├── card-request.ts             # Processor and ISO 8583 request parsing, DE39 response codes
    ├── card-verify.ts              # Pure mandate-chain verification for one card purchase
    ├── card-authorizer.ts          # createCardAuthorizer: verify, reserve the hold, sign the receipt
    ├── card-receipt.ts             # Signed human-readable receipts (mandate-card-receipt+jws)
    └── hold-store.ts               # SpendHoldStore over the core spend ledger, in memory or in a Durable Object
packages/lab/                       # @sibylline-labs/mandate-lab ("dependencies": {}, Mandate inlined at build)
├── package.json                    # `mandate-lab` bin + browser-safe engine export
├── tsconfig.json                   # Declarations -> dist/ (.d.ts); JS comes from scripts/build-lab.ts
├── tsconfig.core.json              # Pure WebCrypto check ("types": []) over everything outside cli/
└── src/
    ├── index.ts                    # Engine barrel export
    ├── lab.ts                      # runLab, labPassed, traceDigest
    ├── types.ts                    # Closed LAB_ERROR_CODES & report contracts
    ├── citations.ts                # Verbatim AP2 v0.2.0 / Verifiable Intent v0.1.0 quotes pinned by commit
    ├── world.ts                    # Fixed clock, software passkey, agents, signed roots
    ├── models/upstream.ts          # Ports of the upstream decision rules
    ├── concurrency/                # Injectable dst-attestation@1 contract + built-in seeded runner and shrinker
    ├── scenarios/                  # delegation, constraints, concurrency
    └── cli/                        # Node/Bun CLI (only lab plane allowed to import node:*)
examples/edge-agent-auth/           # Standalone zero-dep Fetch / Cloudflare Worker HTTP PoP & Agent Browser quickstart
examples/executor-app/              # Deployable Mandate Executor app (SQLite + React 19 UI + demos)
├── package.json                    # Pins apps@0.0.1-beta.143 + react@19.3.1 + react-dom@19.3.1
├── tsconfig.json                   # Strict TS check over server + React UI
├── migrations/0001_mandate_audit.sql # App-scoped SQLite schema (config, decisions, demo tables)
├── scopes.ts                       # Custom MandateRegistry (refund:issue, github:merge) & mapper
├── schema.ts                       # Shared apps schemas for server & React UI
├── config.ts                       # Runtime verifier configuration defaults
├── mandate-ops.ts                  # Runtime verifier state, ring buffer, inspect/verify helpers
├── demo-tools.ts                   # review-refunds & github-merge demo operations
├── index.ts                        # defineApp entry with withMandateApprovals
└── ui/                             # React 19 + Tailwind v4 SPA (passkey WYSIWYS sign/attenuate/inspect)
examples/cloudflare-alchemy/         # Self-hosted single-tenant Tier 2 authority on Cloudflare (own bun.lock; not a workspace)
├── alchemy.run.ts                  # Alchemy stack: one Worker + one SQLite Durable Object + secrets
├── scripts/keygen.ts               # Writes .env (org id, P-256 signing key, admin + agent tokens)
├── src/worker.ts                   # Routes, bearer roles, body validation, problem+json
├── src/authority.ts                # Durable Object: mint, attenuate, spend, revoke inside transactionSync
├── src/schema.ts                   # SQLite tables (CHECK spend cap, UNIQUE idempotency) + recursive queries
├── src/config.ts                   # Fail-closed secret validation + public JWKS
├── src/http.ts                     # Constant-time bearer auth, bounded JSON bodies
└── tests/                          # alchemy dev (local workerd) end-to-end suite
examples/executor-refunds/          # Standalone < 5-min zero-account Executor refunds quickstart (Node ESM)
examples/mandate-pay/               # Turnkey Mandate Pay Executor app template (Crossmint + AgentCard + brief:read)
├── package.json                    # Template manifest (apps, mandate, mandate-executor, mandate-payments, React 19)
├── tsconfig.json                   # Strict TS check over server + React UI
├── migrations/0001_mandate_pay.sql # App-scoped SQLite schema (mandates, briefs, checkout runs, spend caps, audit)
├── skills/mandate-pay/SKILL.md     # Bundled agent operating contract for Executor MCP
├── accounts.ts                     # Crossmint, AgentCard v2, and optional Mandate Authority providers
├── scopes.ts                       # Custom MandateRegistry (payments:spend + hierarchical brief:read)
├── schema.ts                       # Shared apps schemas for server & React UI
├── config.ts                       # Runtime config, Local/Cloud WebAuthn origin policy & SQLite DTO helpers
├── sqlite-store.ts                 # Durable SQLite PaymentStateStore & IdempotencyStore
├── mandate-usage.ts                # Spend & uses shown per stored Mandate, read from the enforced buckets
├── rail-helpers.ts                 # Crossmint RS256 JWT & AgentCard adapter builders + proof resolution
├── attack-lab.ts                   # 4-case cryptographic negative-proof simulation suite
├── tools-*.ts & index.ts           # defineApp entry & modular MCP tools (mandate, brief, crossmint, agentcard)
└── ui/                             # React 19 + Tailwind v4 SPA (Touch ID / Simulated key, ?scope= signing links, Cards & Vault, Live Checkout, Audit Lab)
examples/mcp-gateway/               # Standalone < 5-min zero-account local HTTP MCP gateway quickstart (Node ESM)
examples/git-commit-guard/          # Standalone < 5-min zero-account git pre-push hook & mandate exec quickstart
examples/payment-rails/             # Standalone Crossmint & AgentCard Mandate payment-rails demo (mock + live)
playground/                         # Zero-backend interactive Touch ID Passkey Playground
├── index.html                      # Static SPA entry (no backend, no external CDNs)
├── style.css                       # Self-contained dark cryptographic studio stylesheet
├── serve.ts                        # Local localhost static server (WebAuthn secure context)
├── tsconfig.json                   # Pure browser WebCrypto/DOM TS check ("types": [])
└── src/                            # Modular TS bundled via Bun.build -> playground/dist/playground.js
    ├── presets.ts                  #   6-type narrows() lattice presets (Agent Browser & Fintech API first)
    ├── webauthn.ts                 #   WebAuthn ES256 enrolment + frozen WYSIWYS signing
    ├── simulated-key.ts            #   Clearly badged ephemeral P-256 Simulated Software Key fallback
    ├── edge-pop.ts                 #   Interactive Edge HTTP Request & PoP Verifier panel
    ├── tamper.ts                   #   1-byte tamper helpers (scope, sig, UV flag, child JWS)
    ├── render.ts                   #   Escaped DOM renderers for WYSIWYS, chain, and checks
    ├── verifier-tab.ts             #   Standalone offline proof verifier tab (v1 + legacy)
    └── main.ts                     #   4-step playground orchestration
vectors/                            # Language-agnostic JSON golden test vectors
├── README.md
├── offline-v1.json                 # Tier 1 positive & negative WebAuthn + JWS chain vectors
├── narrows-v1.json                 # 6-type narrows() lattice & scope grammar vectors
├── stamp-v1.json                   # Tier 2 JWKS MandateStamp positive & negative vectors
├── legacy-attestation-v1.json      # Back-compat mandate-offline-proof@1 vectors
├── http-pop.json                   # HTTP Request PoP (mandate-pop+jws) positive & negative vectors
├── strict-wire-v1.json             # DER-first signatures, undeclared-key refusals, replay-store capacity
└── card-jit-v1.json                # JIT card authorization decisions & signed-receipt vectors
rules/                              # ast-grep plane-boundary lint rules (severity: error)
rule-tests/                         # ast-grep rule verification fixtures
scripts/
├── bench-card-jit.ts               # JIT card latency gate: pure verify + workerd with a Durable Object hold
├── generate-card-vectors.ts        # writes vectors/card-jit-v1.json
├── build-playground.ts             # bundles playground/src/main.ts -> playground/dist/playground.js
├── build-lab.ts                    # bundles packages/lab into self-contained dist/ JS
├── check-hygiene.ts                # dependencies:{}, 300-LOC cap, layout, docs/ERRORS.md parity
├── scrub-check.ts                  # public-repo tree & git-history scrub gate
├── fuzz.ts                         # adversarial suite entry point: fuzz:*, dst:financial, stress:dos, e2e:redteam
├── fuzz-verify.ts                  # checks that a sharded soak ran every seed
├── stamp-release.sh                # release: stamps version + core peer range (^version) before npm publish
├── generate-vectors.ts             # deterministic golden vector generator
└── test-workerd.ts                 # bundles all packages into workerd (zero nodejs_compat) + a Durable Object spend-hold race
tests/                              # Bun unit/integration/CLI/OpenAPI/package tests, seeded spend schedules and the strict-wire vector generator (support/), Node/Bun runners, e2e/{clean-room-examples,executor-live,playground-webauthn}.test.ts
tests/fuzz/                         # Seeded adversarial suite against packages/*/dist (README.md has the commands)
├── campaigns/                      # one file per campaign: self, crypto, lattice, wire-pop, redaction, financial, mutation, stress, redteam
├── lib/                            # generators, reference models, mutants, shrinker and attestations
├── runtime/                        # code run inside Node, workerd and Chromium
└── wycheproof/                     # vendored Project Wycheproof vectors
docs/                               # ARCHITECTURE.md, THREAT-MODEL.md, ERRORS.md, dev/LAYOUT.md, dev/surfaces/ (defect classes per surface), openapi/mandate-v1.yaml
.github/workflows/                  # ci.yml (cross-runtime PR gates), adversarial-soak.yml (PR smoke; full soak nightly and before a release) & release.yml (OIDC npm publish, after the soak)
```
