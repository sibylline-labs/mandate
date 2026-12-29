# Changelog

## Unreleased

### Fixed

- `createPaymentMandateGate`: a delegated agent could spend its cap twice, once itself and once through a sub-agent it delegated to. The leaf hop was keyed by the chain digest, but the same hop was keyed by its own digest once it had a child. Every hop is now keyed by its own digest, as the card authorizer already does, so an agent and its sub-agents share one cap.
- `max_uses` is now counted on every hop of an offline chain, so a sub-agent's draws consume its parents' `max_uses`.

### Changed

- `PaymentStateStore` gains `incrementUses(hops)`, which counts one use on every hop or on none. A custom store must implement it; `incrementUse` stays.

### Upgrade notes

- Spend and use counters in a persisted `PaymentStateStore` are keyed by hop digest, and the leaf hop's key changed. Existing leaf counters are not found under the new key, so they reset to zero on upgrade. Draws made before the upgrade stop counting against their agent's cap and `max_uses`. Spend under a parent hop and its root still counts, because those keys did not change. If a cap must carry over, revoke and re-issue the affected mandates.
