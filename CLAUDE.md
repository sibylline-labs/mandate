# CLAUDE.md

Mandate is a public MIT TypeScript monorepo publishing `@sibylline-labs/mandate` (`packages/core/`) and language-agnostic golden test vectors (`vectors/`).

## Commands

```bash
bun install --frozen-lockfile   # install workspace devDependencies (respects .npmrc)
bun run typecheck               # strict TS check: core WebCrypto-only, full package, and root scripts/tests
bun run build                   # compile packages/core/src -> packages/core/dist (.js + .d.ts)
bun run lint:ast-grep           # enforce core/testing plane boundaries + run rule-tests/
bun run lint:hygiene            # enforce dependencies:{}, 300-LOC ceiling, layout, docs/ERRORS.md parity
bun run lint:scrub              # scan tree and git history for private references or leaked literals
bun run test:bun                # Bun unit, integration, CLI, package, and golden vector suite
bun run test:node               # Node >= 20 golden vector runner against packages/core/dist/
bun run test:workerd            # Cloudflare workerd golden vector runner (no nodejs_compat)
bun run ci                      # run all gates end-to-end
```

## Architectural Rules

- **Zero runtime dependencies**: `packages/core/package.json` keeps `"dependencies": {}`. Never add runtime packages to `packages/core`.
- **Three isolated source planes** under `packages/core/src/`:
  - `src/core/` — pure ES2022 + WebCrypto + Fetch API (`tsconfig.core.json` sets `"types": []`; `ast-grep` bans `node:*` and `cli/` imports).
  - `src/testing/` — pure WebCrypto in-memory reference authority (`createMemoryAuthority`) and soft authenticator (same WebCrypto-only constraints).
  - `src/cli/` — thin Node/Bun CLI (`verify`, `inspect`, `attenuate`, `exec`); the only plane allowed to import `node:*`.
- **Small, focused modules**: target 80–220 lines per source file; `scripts/check-hygiene.ts` enforces a 300-line ceiling.
- **Fail closed and redact bearers**: untrusted inputs are `unknown`; malformed, expired, widened, or unknown inputs are refused; `mnd_` handles and `mct_` claim tokens are never printed, logged, or placed inside scopes or error strings.
- **Error code documentation**: every refusal/error code declared in `packages/core/src/core/errors/codes.ts` must have a `### <code>` heading in `docs/ERRORS.md`.
- **Public repository hygiene**: never commit internal org references, issue tracker keys, private document labels, or session paths. Run `bun run lint:scrub` before pushing.

## Documentation Map

- `docs/README.md` — documentation index
- `docs/ARCHITECTURE.md` — wire format, two-tier verification flow, and security boundaries
- `docs/ERRORS.md` — stable error/refusal code catalog and remediation
- `docs/dev/LAYOUT.md` — annotated source tree
