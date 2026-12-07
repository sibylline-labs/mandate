# Contributing to Mandate

Contributions to `@sibylline-labs/mandate` and the Mandate v1 open standard are warmly welcomed — including bug fixes, specification clarifications, new golden test vectors, cross-language verifiers, and documentation improvements.

## Development Setup

Requirements:

- [Bun](https://bun.sh) (see `.bun-version`)
- [Node.js](https://nodejs.org) `>= 20`
- [`ast-grep`](https://ast-grep.github.io) (optional locally; enforced in CI)

```bash
bun install --frozen-lockfile
bun run ci
```

## Design Constraints

Please keep the core guarantees intact on every pull request:

1. **Zero runtime dependencies**: `packages/core/package.json` must keep `"dependencies": {}`.
2. **Pure WebCrypto core**: modules under `packages/core/src/core/` and `packages/core/src/testing/` must never import `node:*` built-ins or `src/cli/` so Cloudflare Workers (`workerd`) and browsers stay first-class targets.
3. **Fail closed**: untrusted inputs enter as `unknown`, unknown or malformed inputs are refused, and bearer credentials (`mnd_`, `mct_`) are never echoed into errors or scopes.
4. **Golden vector parity**: wire-format changes must include positive and negative vectors in `vectors/` that pass across Node.js, Bun, and `workerd`.
5. **Document every error code**: every refusal or verification error slug in `packages/core/src/core/errors/codes.ts` must have a matching section in `docs/ERRORS.md`.

## Submitting Changes

1. Fork the repository and create a descriptive feature branch.
2. Run `bun run ci` and verify all runtime suites (Bun, Node, `workerd`), type checks, and lint rules pass.
3. Open a pull request describing the motivation, wire impact (if any), and test coverage.

## Security

Never report a security vulnerability in a public issue or pull request. Follow [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
