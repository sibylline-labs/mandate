# Adversarial suite

Seeded attacks on the compiled packages in `packages/*/dist`. Run `bun run build` first.

```bash
bun run fuzz:smoke                     # every campaign except mutation, about a minute
bun run fuzz:mutation                  # switch off each security guard in turn, a few minutes
bun run fuzz:crypto --seeds 100000     # one campaign, more input
bun run dst:financial --seed 1 --seeds 12000000 --shard 3 --shards 64 --jobs 8 --out soak
```

| Command | What it attacks | What counts as a failure |
|---|---|---|
| `fuzz:self` | the suite's shard arithmetic, generator, shrinker, and repro commands | a planted ledger fault that is missed, or a printed command that does not reproduce |
| `fuzz:crypto` | Project Wycheproof vectors, DER, JWK, scalars, all 256 WebAuthn flag bytes, client data | a wrong verdict, or Bun, Node, and `workerd` disagreeing |
| `fuzz:lattice` | scope containment against an independent model, grammar, displayed sentences, canonical JSON, refs | a grant that widens, or two scopes that read the same |
| `fuzz:wire-pop` | delegation chains with one fault, tokens of one class at another's verifier, rewritten HTTP requests | anything but the exact refusal code, in any runtime |
| `fuzz:redaction` | secrets placed where callers put them | any 12 characters of one in a result, error, log, or CLI line |
| `dst:financial` | the spend ledger over memory, SQLite, and a Durable Object, and the authority, card, and gate layers | any step that differs from the reference model or between stores |
| `fuzz:mutation` | every guard in the files listed in `lib/mutants.ts` | a mutant that nothing notices, or a code in `docs/ERRORS.md` that no call returns |
| `stress:dos` | memory under 90% garbage, latency at the largest legal mandate, `mandate exec` arguments | growth, a missed budget, or a command other than the pinned one |
| `e2e:redteam` | the playground in Chromium, and Workers killed during purchases | a tampered ceremony that verifies, or an approval that a crash loses |

## Reproduce a failure

Every failure prints its seed: run the same command with `--seed <n> --seeds 1`. `dst:financial --out <dir>` also writes a `dst-attestation@1` file with the smallest schedule that still fails and the command to run it.

## Check that the suite can fail

`--inject` plants a fault. Each of these must exit 1:

```bash
bun run dst:financial --inject ignore-revocation   # also leak-on-release, skip-ancestor, never-expire
bun run fuzz:redaction --inject echo
bun run fuzz:mutation --inject blind
bun run stress:dos --inject leak
```

## When you add a guard

`fuzz:mutation` finds new guards in the listed files by itself. If a mutant of yours survives, add the input that tells it apart to `lib/doors-*.ts`. List it in `lib/equivalent.ts` only when no such input exists, with the reason.

## Continuous integration

`.github/workflows/adversarial-soak.yml` runs the smoke and mutation jobs on pull requests. Nightly, on a version tag, and on dispatch it also runs 12 million ledger seeds over 64 shards, and checks from the attestations that no shard skipped any.
