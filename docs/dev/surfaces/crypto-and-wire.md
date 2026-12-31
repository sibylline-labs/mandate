# Defect classes: crypto and wire

What to check on a change to the `crypto-and-wire` surface in `.claude/surfaces.yml`. Each class comes from the
[threat model](../../THREAT-MODEL.md) or a defect this code has had. Tests are cited by title.

## C1: Ambiguous bytes accepted

**Shape:** a decoder accepts two encodings of one value, or reads one input two ways.

**Why it kills:** a verifier and a signer can disagree about what was signed.

**Fingerprint:** a DER signature with short limbs is also 64 bytes, so trying raw `r || s` first misreads it.
`derToP1363` tries DER first and takes raw signatures only with `allowRawP1363`. A base64url decoder that does not
re-encode and compare accepts non-zero trailing bits.

**Typical severity:** high.

**Check mode:** deterministic. `vectors/strict-wire-v1.json` in every runtime.

## C2: Undeclared member ignored

**Shape:** a parser drops a key it does not know instead of refusing the payload.

**Why it kills:** the dropped key may be a constraint the signer relied on, so the grant is broader than intended.

**Fingerprint:** a new wire type parsed without `closedKeys` and `hasOnlyKeys`. Issuer JWKS entries and WebAuthn
`clientDataJSON` are the only open shapes, and nothing in them is read as authority.

**Typical severity:** high.

**Check mode:** deterministic. `every contract validator accepts its declared keys and refuses one undeclared key`.

## C3: Live nonce forgotten

**Shape:** a replay store evicts an unexpired nonce, or drops it before its proof stops being fresh.

**Why it kills:** a captured request can be sent again.

**Fingerprint:** eviction of the oldest entry at capacity, or an expiry of exactly `iat + maxAge` when stores drop
entries at `expiresAt <= now`.

**Typical severity:** high.

**Check mode:** deterministic. `createMemoryReplayStore refuses new nonces at capacity and frees them on expiry` and
`a PoP cannot be replayed at the last second of its freshness window with zero clock skew`.

## C4: Check skipped or reordered

**Shape:** a verification step becomes optional, returns success on an unexpected input, or runs after the state it
guards.

**Why it kills:** a forged or stale proof passes, or an unauthenticated caller fills the replay store.

**Fingerprint:** `typ`, `alg`, user presence, user verification or `chain_digest` no longer compared;
`replayStore.consume` called before the signature, freshness and scope checks.

**Typical severity:** critical.

**Check mode:** hybrid. `tests/http-pop.test.ts` and `tests/offline.test.ts` cover the known attacks. A new step needs a reader.
