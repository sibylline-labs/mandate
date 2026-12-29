# Reviewing Mandate

Check a change against these. `docs/THREAT-MODEL.md` and `docs/ARCHITECTURE.md` hold the reasoning.

## Authority

- A child mandate never widens its parent's scope, budget or lifetime.
- Untrusted input is `unknown`. Malformed, expired, widened or unknown input is refused, never defaulted.
- `mnd_` handles and `mct_` claim tokens never reach a log, an error string or a scope.
- A bearer credential goes only to the host it was configured for.
- A change to a signed or digested structure keeps the golden vectors in `vectors/` passing in every runtime.

## Structure

- Published packages keep `"dependencies": {}`. This is why they use plain `fetch` and no HTTP or effect library.
- Code outside `cli/` imports no `node:*` module (`bun run lint:ast-grep`).
- A package declares in its `pragma.ts` what it owns (`bun run lint:pragma`).
- Source files stay at or under 300 lines, and every refusal code has a heading in `docs/ERRORS.md`.

## Releases and hygiene

- Release jobs publish with OIDC trusted publishing and hold no registry token.
- `.npmrc` supply-chain settings are not weakened.
- `bun run lint:scrub` passes: no private references in the tree or the history.
