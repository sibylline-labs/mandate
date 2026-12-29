# Changelog

## Unreleased

### Added

- `createLedgerSpendHoldStore({ store, now? })` backs `createCardAuthorizer` with the spend ledger in `@sibylline-labs/mandate`. Give it `createSqlSpendStore(ctx.storage)` to keep card holds in a SQLite Durable Object.

### Fixed

- `createPaymentMandateGate`: a delegated agent could spend its cap twice, once itself and once through a sub-agent it delegated to. The leaf hop was keyed by the chain digest, but the same hop was keyed by its own digest once it had a child. Every hop is now keyed by its own digest, as the card authorizer already does, so an agent and its sub-agents share one cap.
- `max_uses` is now counted on every hop of an offline chain, so a sub-agent's draws consume its parents' `max_uses`.
- The `@sibylline-labs/mandate` peer range now matches the core version released with this package. `0.3.0` declared `^0.1.0`, so npm installed core `0.1.0` beside it.

### Changed

- `createMemorySpendHoldStore` now runs on the same ledger. Approvals, declines and retransmissions are unchanged, except that a purchase over the cap on a mandate with no uses left may now decline with `exhausted` (`65`) instead of `cap_exceeded` (`61`).
- `capture` and `release` return `false` for a hold that has lapsed. Capturing one could push spend past the cap.
- `revokeRoot` ends the root's live holds, so they can no longer be captured or released.
- Holds last at most 31 days. A longer `holdTtlSeconds` is shortened, and the decision reports the real expiry.
- `PaymentStateStore` gains `incrementUses(hops)`, which counts one use on every hop or on none. A custom store must implement it; `incrementUse` stays.

### Upgrade notes

- Spend and use counters in a persisted `PaymentStateStore` are keyed by hop digest, and the leaf hop's key changed. Existing leaf counters are not found under the new key, so they reset to zero on upgrade. Draws made before the upgrade stop counting against their agent's cap and `max_uses`. Spend under a parent hop and its root still counts, because those keys did not change. If a cap must carry over, revoke and re-issue the affected mandates.
