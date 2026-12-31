# CLAUDE.md

Mandate is a public MIT TypeScript monorepo publishing `@sibylline-labs/mandate` (`packages/core/`), `@sibylline-labs/mandate-executor` (`packages/executor/`), `@sibylline-labs/mandate-mcp` (`packages/mcp/`), `@sibylline-labs/mandate-payments` (`packages/payments/`), `@sibylline-labs/mandate-lab` (`packages/lab/`), a deployable Executor demo app (`examples/executor-app/`), standalone quickstart examples (`examples/*/`), and language-agnostic golden test vectors (`vectors/`).

## Commands

```bash
bun install --frozen-lockfile   # install workspace devDependencies (respects .npmrc)
bun run typecheck               # strict TS check: core/executor/mcp WebCrypto-only, full packages, example app, and root scripts/tests
bun run build                   # compile packages/{core,mcp,executor}/src -> dist (.js + .d.ts)
bun run lint:ast-grep           # enforce core/testing/executor/mcp plane boundaries + run rule-tests/
bun run lint:pragma             # architecture rules declared in pragma.ts (root and per package)
bun run lint:hygiene            # enforce dependencies:{}, 300-LOC ceiling, layout, docs/ERRORS.md parity
bun run lint:scrub              # scan tree and git history for private references or leaked literals
bun run test:bun                # Bun unit, integration, CLI, OpenAPI, package, and golden vector suite
bun run test:clean-room         # isolated offline npm-pack tarball E2E running all 3 standalone examples verbatim
bun run test:executor-e2e       # live local `executor serve` E2E suite for examples/executor-app + mandate-mcp
bun run test:playground-e2e     # headless Chromium virtual WebAuthn E2E suite for playground/
bun run playground:dev          # serve playground/ on http://localhost:4173/
bun run test:cloudflare-alchemy # isolated install + typecheck + `alchemy dev` local workerd E2E for examples/cloudflare-alchemy
bun run test:node               # Node >= 20 golden vector runner against packages/core/dist/
bun run test:workerd            # Cloudflare workerd golden vector + executor/core + mcp runner (no nodejs_compat)
bun run bench:card              # latency gate: JIT card verify p99 < 10ms, workerd + Durable Object hold p99 < 100ms (needs a build)
bun run fuzz:smoke              # adversarial suite (tests/fuzz/): every campaign except mutation, at its default size (needs a build)
bun run fuzz:mutation           # switch off each security guard in turn; every mutant must be caught
bun run fuzz:self               # one campaign at a time (add --seed/--seeds): the suite's own shards, shrinker, and repro commands
bun run fuzz:crypto             # signatures, keys, and WebAuthn in Bun, Node, and workerd
bun run fuzz:lattice            # scope containment, grammar, displayed text, and canonical JSON
bun run fuzz:wire-pop           # token confusion, delegation chains, and HTTP proof of possession
bun run fuzz:redaction          # planted secrets in results, errors, logs, and CLI output
bun run dst:financial           # spend ledger, card, gate, and authority simulation
bun run stress:dos              # memory under hostile load, worst-case latency budgets, and `mandate exec` arguments
bun run e2e:redteam             # Chromium passkey attacks on the playground and a crashing Worker
bun run ci                      # run all gates end-to-end (the adversarial suite runs in adversarial-soak.yml)
```

## Architectural Rules

- **Zero runtime dependencies**: `packages/core/package.json`, `packages/executor/package.json`, `packages/mcp/package.json`, `packages/payments/package.json`, and `packages/lab/package.json` keep `"dependencies": {}`. Never add runtime packages to published workspace packages (`@sibylline-labs/mandate` and optional `apps` are declared strictly in `peerDependencies`). `packages/lab` inlines the Mandate packages into its bundle (`scripts/build-lab.ts`), so it has no peers.
- **Plain `fetch` in published code**: published packages do not adopt a runtime HTTP or effect library (for example `@sibylline-labs/hera`); that would break the zero-dependency rule. The CLI JWKS load and the payment-rail adapters use `fetch`.
- **Isolated pure-WebCrypto source planes**:
  - `packages/core/src/core/`, `packages/core/src/testing/`, `packages/executor/src/`, `packages/mcp/src/`, `packages/payments/src/`, and `packages/lab/src/` outside `cli/` — pure ES2022 + WebCrypto + Fetch API (`tsconfig.core.json` sets `"types": []`; `ast-grep` bans `node:*`, bare Node built-ins, and `cli/` imports).
  - `packages/core/src/cli/` — thin Node/Bun CLI (`verify`, `inspect`, `attenuate`, `exec`). With `packages/lab/src/cli/`, the only published planes allowed to import `node:*`.
- **Small, focused modules**: target 80–220 lines per source file; `scripts/check-hygiene.ts` enforces a 300-line ceiling across `packages/{core,executor,mcp,payments,lab}/src/`, `examples/cloudflare-alchemy/{alchemy.run.ts,src,scripts,tests}`, `examples/{edge-agent-auth,executor-app,executor-refunds,mcp-gateway,git-commit-guard,payment-rails}/`, and `playground/src/`.
- **Fail closed and redact bearers**: untrusted inputs are `unknown`; malformed, expired, widened, or unknown inputs are refused; `mnd_` handles and `mct_` claim tokens are never printed, logged, or placed inside scopes or error strings.
- **Error code documentation**: every refusal/error code declared in `packages/core/src/core/errors/codes.ts`, `packages/executor/src/types.ts`, `packages/mcp/src/types.ts`, `packages/payments/src/types.ts`, and `packages/lab/src/types.ts` must have a `### <code>` heading in `docs/ERRORS.md`.
- **Public repository hygiene**: never commit internal org references, issue tracker keys, private document labels, or session paths. Run `bun run lint:scrub` before pushing.

## Documentation Map

- `docs/README.md` — documentation index
- `docs/ARCHITECTURE.md` — wire format, two-tier verification flow, HTTP PoP, and security boundaries
- `docs/THREAT-MODEL.md` — adversary model, anti-fraud threat analysis, and protocol comparison
- `docs/ERRORS.md` — stable error/refusal code catalog and remediation
- `docs/dev/LAYOUT.md` — annotated source tree
