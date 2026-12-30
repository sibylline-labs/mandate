# Changelog

## Unreleased

### Added

- `createLedgerSpendHoldStore({ store, now? })` backs `createCardAuthorizer` with the spend ledger in `@sibylline-labs/mandate`. Give it `createSqlSpendStore(ctx.storage)` to keep card holds in a SQLite Durable Object.
- `SpendHoldStore.abort(rootId, holdId)` (optional) and the `waitUntil` option of `createCardAuthorizer`, which undo a hold that lands after `holdTimeoutMs`. Both built-in stores implement `abort`.
- `line` on an online credential, `readLeaf` on `PaymentAuthorityLike`, and the refusal code `line_unverified`.

### Fixed

- `createCardAuthorizer`: a hold that was recorded after `holdTimeoutMs` kept the money for up to the hold's whole life and spent a use, although the purchase had been declined. It is now withdrawn.
- Overlapping `payments:spend` scopes on one hop no longer add up. A purchase counts against every scope that describes it, not only the first in code-point order, which could also refuse a purchase while a wider scope had room.
- `createPaymentMandateGate`, online: a duplicate `Idempotency-Key`, a revoked root and a full cap are refused before `authority.use`, so they no longer spend a use.
- `createPaymentMandateGate`, online: every scope given to `registerRootCap` is enforced, not only one of them, and a failed key fetch after a grant is an `authority_error` instead of a thrown error.
- `createPaymentMandateGate`, online: the caps of mandates between the root and the presented one are now enforced.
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

- Online payments may now be refused with `line_unverified`. Pass `line`, or use an Authority that serves `readLeaf`, as `createAuthorityClient` does. `readLeaf` is enough for a root, and for a direct child of a root given to `registerRootCap`; a deeper mandate always needs `line`.
- `registerRootCap` now throws on a scope that is not canonical, or a `capCents` that is not a whole number, even when both are given. Such a cap was accepted and never enforced.
- If you wrap the hold store in a Durable Object, forward `abort` as well, and set `waitUntil`.
- A custom `SpendHoldStore` can now receive several `hops` entries with one `hopId`, one per cap. Count the use once.
- A mandate whose scopes overlap may allow less than before, because each purchase now counts against all of them. That includes a scope for a merchant or category that the purchase does not state. Caps that were not charged before the upgrade start from zero.
- Spend and use counters in a persisted `PaymentStateStore` are keyed by hop digest, and the leaf hop's key changed. Existing leaf counters are not found under the new key, so they reset to zero on upgrade. Draws made before the upgrade stop counting against their agent's cap and `max_uses`. Spend under a parent hop and its root still counts, because those keys did not change. If a cap must carry over, revoke and re-issue the affected mandates.
