# Defect classes: playground and lab

What to check on a change to the `playground-and-lab` surface in `.claude/surfaces.yml`. Each class comes from the
[threat model](../../THREAT-MODEL.md) or a rule the code states for itself. Tests are cited by title.

## P1: Shown text is not the signed text

**Shape:** the request passed to the passkey differs from the one on screen.

**Why it kills:** the page demonstrates informed consent, and the person signs something they were not shown.

**Fingerprint:** a request rebuilt between display and signing instead of passing the one frozen `PreparedRoot`.

**Typical severity:** high.

**Check mode:** reader. `playground/src/webauthn.ts` states the rule.

## P2: Proof text becomes markup

**Shape:** text from a pasted proof reaches the page unescaped.

**Why it kills:** a crafted proof runs script on a page that signs with a passkey.

**Fingerprint:** a value from a proof, an error detail or a scope placed in an HTML string without `esc()`.

**Typical severity:** high.

**Check mode:** reader. Every value interpolated in `playground/src/render.ts` and `playground/src/edge-pop.ts`.

## P3: Software key passes for hardware

**Shape:** a simulated key is used without its warning, or replaces a passkey silently.

**Why it kills:** a reviewer concludes that hardware signed when nothing did.

**Fingerprint:** a fallback to the simulated key on a WebAuthn error, or a result view without the simulated banner.

**Typical severity:** medium.

**Check mode:** reader.

## P4: Claim the code does not hold

**Shape:** the lab reports an attack as reproduced or blocked when the run did not show it, or quotes a specification
wrongly.

**Why it kills:** the project publishes a false statement about its own security or another protocol's.

**Fingerprint:** a scenario result written as a constant; a citation without a pinned commit and line; a pass while a
selected scenario did not run.

**Typical severity:** medium.

**Check mode:** hybrid. `packed CLI installs without other packages and reproduces the golden trace` pins the output. A
new or changed quote is compared with its source.
