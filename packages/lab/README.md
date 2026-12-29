# `@sibylline-labs/mandate-lab`

Replays five failures, each scoped to what it actually hits: the **AP2 v0.2** protocol or its reference sample, and the **Verifiable Intent v0.1** protocol or its reference SDK defaults. It then runs **Mandate** on the same inputs. No account, network access or configuration needed.

```bash
bunx @sibylline-labs/mandate-lab
# or
npx @sibylline-labs/mandate-lab
```

It exits `0` only when every attack reproduces on the upstream model and Mandate authorises £0.00 outside the user's intent.

## Scenarios

| `--scenario` | What goes wrong | Applies to | Mandate refusal |
|---|---|---|---|
| `multi-hop-delegation` | L3 credentials must not carry `cnf`, so an agent cannot give a sub-agent a smaller budget. Lending the key gives away the whole budget. | Verifiable Intent | `not_covered`, `widened` |
| `unknown-constraint` | The default checker mode skips a constraint type it does not know and reports success. | Verifiable Intent SDK defaults | `scope_unregistered` |
| `mid-checkout-revocation` | A purchase signed after the user withdraws consent still verifies. | Both | `revoked` |
| `unguarded-signing` | The sample signing tool relies on a prompt to check the amount first. | AP2 reference sample | `widened` |
| `concurrent-double-spend` | Racing agents check the same stale spend total. | Budget steps as written in both | `cap_exceeded` |

Each scenario prints the text it relies on, with a link to the exact lines at the commit of the release tag:

- AP2 `v0.2.0`: `b4587ac1d055888a73b4b21750973cffba961793`
- Verifiable Intent `v0.1.0`: `1dc3d4189512041fb3d0f8348fe100dfe25ced91`

## What this does not show

- The upstream side runs small ports of the cited rules and sample code, not AP2 or Verifiable Intent production software.
- Single-hop `cnf` delegation works in both protocols. AP2 leaves agent-to-agent delegation out of scope and does not prohibit it.
- AP2 rejects unknown constraints. Verifiable Intent also requires rejection in open mandates, but its checker only does so when the caller says the mandate is open.
- A compliant AP2 Credential Provider refuses the over-limit mandate in `unguarded-signing`. The amount shown was signed, not captured.
- A payment network that checks and records spend in one serialisable transaction is not exposed to `concurrent-double-spend`.
- Mandate's offline Tier 1 proofs cannot be revoked before they expire, and cannot enforce a cumulative cap by themselves. Those two results use the online authority and a shared spend store.
- Bounded delegation is not new. [ERC-7710](https://eips.ethereum.org/EIPS/eip-7710), created in 2024, standardises redeeming delegations for smart contract accounts.

The CLI prints the full list beside each result.

## Options

| Option | Effect |
|---|---|
| `--scenario <id>` | Run one scenario |
| `--seed <n>` | First seed for the concurrency search (default `1`) |
| `--seeds <n>` | Number of seeds, up to `10000` (default `1000`) |
| `--json` | Print the trace. It holds no timings, keys or signatures, so the same version and options always print the same bytes |

Exit codes: `0` pass, `1` an attack did not reproduce or was not blocked, `2` bad usage.

## Use the engine

The package root has no Node imports and runs in browsers.

```ts
import { labPassed, runLab } from "@sibylline-labs/mandate-lab";

const report = await runLab({ seed: 1, seedCount: 1_000 });
console.log(labPassed(report), report.summary);
```

`runLab({ concurrencyDst })` replaces the built-in concurrency runner. Pass a function with the `MandateConcurrencyDst` type: it is called once with `mode: "vulnerable-ap2"` and once with `mode: "mandate-hold"`, and returns a `dst-attestation@1` report. The lab fails if the baseline does not overspend or the hold does not pass every seed.

## License

MIT
