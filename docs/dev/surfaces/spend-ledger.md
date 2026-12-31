# Defect classes: spend ledger

What to check on a change to the `spend-ledger` surface in `.claude/surfaces.yml`. Each class comes from the
[threat model](../../THREAT-MODEL.md) or a defect this code has had. Tests are cited by title.

## S1: Check and charge split

**Shape:** a balance is read in one step and charged in another, with other work able to run in between.

**Why it kills:** racing purchases each see room under the cap, and together pass it.

**Fingerprint:** an `await` inside a store transaction, or a cap check outside `reserve` treated as the decision.

**Typical severity:** critical.

**Check mode:** deterministic. `check-then-charge overspends within 20 seeds` shows the defect, and the seeded
schedules beside it must hold.

## S2: Cap chosen by the buyer

**Shape:** a purchase is charged to one matching cap instead of all of them.

**Why it kills:** overlapping scopes add up, so the buyer picks an amount or category to reach a fresh bucket.

**Fingerprint:** the first covering scope taken as the bucket, or a purchase that omits its merchant escaping that
merchant's cap.

**Typical severity:** high.

**Check mode:** deterministic. `a purchase counts against every cap that describes it, and a release returns all of them`
and `leaving a limit out, or stating it broadly, does not avoid its cap`.

## S3: Hop not charged

**Shape:** a mandate between the root and the buyer has a cap that nobody charges.

**Why it kills:** sub-agents spend past the limit of the agent that delegated to them.

**Fingerprint:** budgets built from the root and leaf only, or a delegation line trusted without matching its digests to
the grant.

**Typical severity:** high.

**Check mode:** deterministic. `agents share the cap of the mandate between them and the root` and
`a line that is not the mandate's own is refused`.

## S4: Hold stranded or revived

**Shape:** a hold outlives the decision it belongs to, or an ended hold becomes active again.

**Why it kills:** a declined purchase keeps the money, or freed money is spent twice.

**Fingerprint:** a hold that lands after its timeout and is not withdrawn; expiry computed from the clock on each read
instead of written once.

**Typical severity:** high.

**Check mode:** deterministic. `tests/card-late-hold.test.ts` and
`an expired hold stays ended when the clock runs backwards`.
