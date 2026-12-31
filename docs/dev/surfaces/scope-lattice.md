# Defect classes: scope lattice

What to check on a change to the `scope-lattice` surface in `.claude/surfaces.yml`. Each class comes from the
[threat model](../../THREAT-MODEL.md). Tests are cited by title.

## L1: Widening accepted

**Shape:** `narrows()` returns `true` for a child that allows something its parent does not.

**Why it kills:** a delegate raises its own authority with valid signatures.

**Fingerprint:** a comparison turned around for one of the six types, or a child that omits a parameter its parent
bounds and is read as within the bound instead of unlimited.

**Typical severity:** critical.

**Check mode:** deterministic. `narrows enforces all 6 parameter lattice orders and rejects widening on each`. A new
parameter type needs its own widening case in `vectors/narrows-v1.json`.

## L2: Parents merged

**Shape:** a child is covered by taking one parameter from each of two parent scopes.

**Why it kills:** `[amount=500 & tier=medium]` and `[amount=200 & tier=high]` would grant `amount=300 & tier=high`,
which nobody signed.

**Fingerprint:** coverage computed per parameter across scopes, or a result that depends on scope order.

**Typical severity:** critical.

**Check mode:** deterministic.
`coveringScope scans all parent scopes without merging and returns the least covering literal regardless of order`.

## L3: Reference boundary escaped

**Shape:** a `url:`, `path:` or `github:` reference is compared as text instead of by segment.

**Why it kills:** a grant on one path reaches a sibling path or another host.

**Fingerprint:** `startsWith` on a reference body, so `url:api.bank.example/v1` contains
`url:api.bank.example/v10`; or `.` and `..` segments that parse.

**Typical severity:** high.

**Check mode:** hybrid. The vectors cover the built-in providers. A new provider, or a caller's `refContains`, needs a
reader.

## L4: Signed text hidden

**Shape:** `describeMandateScope` returns a sentence that leaves out a signed parameter.

**Why it kills:** a person approves a sentence that does not say what they signed.

**Fingerprint:** a registry template without a placeholder for a parameter, and no fallback that appends it.

**Typical severity:** high.

**Check mode:** deterministic. `describeMandateScope renders template placeholders and appends extra optional params`.
