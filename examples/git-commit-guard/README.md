# Git Commit & Push Guard Quickstart (`examples/git-commit-guard`)

Gate `git push` and agent shell commands with passkey-signed Mandate proofs and the `mandate` CLI in under 2 minutes — zero external accounts, zero third-party runtime dependencies.

## Prerequisites

- **Node.js `>= 20`**
- **`git`** on `PATH`

## Run in 60 Seconds

```bash
npm install @sibylline-labs/mandate
npm start
```

## What It Demonstrates

`demo.mjs` spins up a local scratch bare remote and working repository pointed at `./hooks/pre-push`, then runs real `git push` and `mandate` CLI commands:

1. **Fail-closed default**: `git push origin release` with no `MANDATE_PROOF` fails with `missing_mandate` (exit `1`), leaving the remote unchanged.
2. **Passkey root + `mandate inspect`**: Signs a root Mandate covering `mandate:git:push?repo=github:acme/payments` and renders its plain-English description via `mandate inspect`.
3. **CLI attenuation (`mandate attenuate` + `mandate verify`)**: Narrows the root proof to a single branch (`branch=release`, `max_depth: 0`) and verifies the 1-hop ES256 chain.
4. **Authorized push**: `git push origin release` passes the `pre-push` hook and lands `refs/heads/release` on the bare remote.
5. **Branch isolation**: Attempting `git push origin main` with the `release`-only proof is rejected (`not_covered`, exit `1`).
6. **Tamper rejection**: Flipping 1 byte of the WebAuthn signature is rejected (`invalid_signature`, exit `1`).
7. **Canonical `argv_sha256` pinning (`mandate exec`)**: Executes an exact pinned `git rev-parse --short HEAD` command (exit `0`) and refuses a substituted `git status --short` command (`not_covered`, exit `1`).
8. **Unenrolled passkey**: A valid root for the same scope, signed by a passkey that is not in `MANDATE_ENROLLED_KEYS`, is rejected (`root_key_not_enrolled`, exit `1`).

## Install the Hook in Your Own Repository

Point any repository's `core.hooksPath` at `./hooks` (or copy `guard.mjs` + `hooks/pre-push` into your repo) and export your repository slug and verified proof path when pushing:

```bash
git config core.hooksPath /path/to/examples/git-commit-guard/hooks
export MANDATE_REPO="github:your-org/your-repo"
export MANDATE_RP_ID="git.your-org.example"
export MANDATE_ENROLLED_KEYS="/etc/mandate/enrolled-keys.json"
export MANDATE_PROOF="./child-proof.json"
git push origin release
```

`MANDATE_ENROLLED_KEYS` is a JSON list of the public JWKs allowed to approve pushes. Without it the hook refuses every push. Keep the file where the agent that pushes cannot write to it.
