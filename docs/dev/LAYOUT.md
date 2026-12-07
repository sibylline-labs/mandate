# Source Layout

Annotated directory layout of `sibylline-labs/mandate`.

```text
package.json                        # Root Bun/npm workspace scripts & devDependencies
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
    │   ├── scope/                  #   bearer handles, dual-scheme grammar, 6-type ref/narrows lattice, registry
    │   ├── claims/                 #   wire types, digest helpers, runtime validators over unknown
    │   ├── offline/                #   Tier 1 mandate-proof@1 verifier, attenuator, legacy bundle verifier
    │   └── online/                 #   Tier 2 JWKS MandateStamp verifier + Fetch Authority HTTP client
    ├── testing/                    # Plane 2: pure WebCrypto test/reference helpers (@sibylline-labs/mandate/testing)
    │   ├── memory-authority.ts     #   in-memory single-tenant Authority with narrows() & synchronous holder locks
    │   ├── soft-authenticator.ts   #   pure WebCrypto P-256 WebAuthn assertion generator for tests/vectors
    │   └── index.ts
    └── cli/                        # Plane 3: thin Node/Bun CLI (only plane allowed to import node:*)
        ├── bin.ts                  #   #!/usr/bin/env node executable entry
        ├── main.ts                 #   command router & redacted error formatting
        ├── args.ts                 #   zero-dep argv parser
        ├── format.ts               #   human & JSON output formatting
        └── commands/               #   verify, inspect, attenuate, exec (argv_sha256 pinning)
vectors/                            # Language-agnostic JSON golden test vectors
├── README.md
├── offline-v1.json                 # Tier 1 positive & negative WebAuthn + JWS chain vectors
├── narrows-v1.json                 # 6-type narrows() lattice & scope grammar vectors
├── stamp-v1.json                   # Tier 2 JWKS MandateStamp positive & negative vectors
└── legacy-attestation-v1.json      # Back-compat mandate-offline-proof@1 vectors
rules/                              # ast-grep plane-boundary lint rules (severity: error)
rule-tests/                         # ast-grep rule verification fixtures
scripts/
├── check-hygiene.ts                # dependencies:{}, 300-LOC cap, layout, docs/ERRORS.md parity
├── scrub-check.ts                  # public-repo tree & git-history scrub gate
├── generate-vectors.ts             # deterministic golden vector generator
└── test-workerd.ts                 # bundles dist/ + vectors into workerd (zero nodejs_compat)
tests/                              # Bun unit/integration/CLI/package tests + Node/Bun vector runners
docs/                               # ARCHITECTURE.md, ERRORS.md, dev/LAYOUT.md
.github/workflows/                  # ci.yml (cross-runtime PR gates) & release.yml (OIDC npm publish)
```
