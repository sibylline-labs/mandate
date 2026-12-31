# Payment Rails Quickstart (Crossmint + AgentCard)

Standalone runnable demo showing **Mandate Spec v1** cryptographic delegation, per-request HTTP Proof-of-Possession (`X-Mandate-Pop`), cumulative multi-sub-agent spend caps, write-reconcile-key-first `Idempotency-Key` safety, and cascading root revocation across **Crossmint Agent Cards / Checkouts** and **AgentCard virtual cards**.

## Why Mandate + Payment Rails?

Payment rails enforce single-card or single-intent limits, but they do not provide portable, hardware-backed multi-hop attenuation or cascading subtree revocation across fleets of sub-agents:

1. **Human passkey root** (`WebAuthn ES256`, `UP=1`, `UV=1`) signs a canonical `mandate:payments:spend?currency=GBP&max=1500` budget.
2. **Orchestrator attenuates** strictly narrower child Mandates (`narrows()` + leaf `cnf.jwk`) per sub-agent (`max=800&rail=crossmint`, `max=800&rail=agentcard`).
3. **Payment Mandate Gate** verifies every draw (offline WebCrypto + `X-Mandate-Pop` or Tier 2 online Authority + JWKS stamp) and enforces cumulative ceilings across every hop BEFORE touching either rail. Only roots signed by a passkey in `offline.enrolledRootKeys` are accepted.
4. **Over-cap, widened, replayed, or tampered draws** fail closed with **0 upstream rail calls**.
5. **Root cascade revocation** (`gate.revokeRoot(rootId)`) blocks all descendants immediately and fires `DELETE /order-intents/:id` on Crossmint and `POST /api/v2/cards/:card_id/close` on AgentCard.

## 1. Zero-Account Mock Dry-Run (`< 5 seconds`)

Runs the full 9-step multi-hop Crossmint + AgentCard + Tier 2 Authority flow locally with deterministic in-process rail mocks and zero external credentials:

```bash
# From a local checkout of this repository (zero install):
bun examples/payment-rails/index.mjs

# Or standalone once published on npm (Node >= 20):
cd examples/payment-rails
npm install
npm start
```

Expected output:

```text
=== Mandate Payment Rails Demo (Crossmint + AgentCard) ===

[1] Human signed root Mandate (WebAuthn ES256, UP=1, UV=1):
    Scope    : mandate:payments:spend?currency=GBP&max=1500
    Sentence : Spend up to 1500 minor units in GBP
    Digest   : ...

[2] Widened child attempt (2500 > 1500) -> widened
    Attenuated sub-agent A (crossmint, max=800 GBP) and sub-agent B (agentcard, max=800 GBP)

[3] Crossmint order intent created: oi_mock_1 (RS256 JWKS verified, Mandate digest in description)
[4a] Draw 1 (Crossmint 600 GBP, X-Mandate-Pop) -> minted cred_mock_2 (PAN/CVC redacted, cumulative=600/1500)
[4b] Duplicate Idempotency-Key replay -> idempotency_conflict (0 duplicate upstream calls)
[5] Draw 2 (AgentCard 700 GBP, X-Mandate-Pop) -> issued card_mock_1 (last4=4242, cumulative=1300/1500)
[6] Draw 3 (300 GBP exceeds remaining 200 GBP root cap) -> cap_exceeded (0 upstream calls)
[7] 1-byte tampered child proof -> invalid_signature (0 upstream calls)
[8a] Cascade revokeRoot() -> cancelled Crossmint oi_mock_1 & closed AgentCard card_mock_1
[8b] Post-revoke sub-agent draw -> revoked (0 upstream calls)
[9] Tier 2 online Authority spend (900 USD) -> JWKS stamp verified (kid=mandate-memory-1), cascade revoked card_mock_2

ALL PAYMENT RAILS CHECKS PASSED.
```

## 2. Live Sandbox / Production Mode

Export real credentials for Crossmint and/or AgentCard and run `--mode live`. All credentials stay in process memory and are redacted from error messages and logs.

### Crossmint Setup

1. Create a Crossmint staging (or production) project and client-side API key (`ck_staging_...` or `ck_production_...`) with `payment-methods.*` and `order-intents.*` scopes.
2. Configure **Custom JWT (JWKS)** authentication on your Crossmint client key using a public RS256 JWKS generated with `generateRs256KeyPair()` + `exportRs256Jwks()` (Crossmint payment methods require custom tokens or an external JWT provider).
3. Save and register a test card (`paymentMethodId`), then export:

```bash
export CROSSMINT_ENV=staging
export CROSSMINT_API_KEY="ck_staging_..."
export CROSSMINT_PAYMENT_METHOD_ID="pm_..."
export CROSSMINT_USER_JWT="<short-lived RS256 buyer JWT>"
export CROSSMINT_ORIGIN="http://localhost:3000"
```

### AgentCard Setup

Create OAuth2 client credentials in the AgentCard dashboard (**Settings → Developers → Credentials**; sandbox or production) and export:

```bash
export AGENTCARD_CLIENT_ID="ac_client_..."
export AGENTCARD_CLIENT_SECRET="acs_..."
export AGENTCARD_USER_ID="usr_..."  # connected user_id for POST /api/v2/cards
```

Or pass a pre-minted platform bearer token via `AGENTCARD_API_KEY`.

### Run Live Mode

```bash
npm run start:live
```

The live runner creates a Mandate-bound Crossmint order intent and/or AgentCard virtual card and immediately executes `gate.revokeRoot(...)` to cascade-cancel every created test resource cleanly.

## 3. Recording a Walkthrough Video Demo

For a crisp terminal screen recording:

1. Run `clear && npm start` in a clean terminal window to walk through the complete 9-step sequence: passkey root -> widening refusal -> multi-rail sub-agent attenuation -> `X-Mandate-Pop` draws -> `Idempotency-Key` safety -> cumulative cap refusal (0 upstream calls) -> 1-byte tamper fail-closed -> cascade revocation across Crossmint (`DELETE`) & AgentCard (`POST /api/v2/cards/:card_id/close`) -> Tier 2 JWKS stamp.
2. Optionally pair with `npx @sibylline-labs/mandate inspect` or the [Touch ID Playground](https://docs.sibylline.group/mandate/playground/) to show live hardware passkey signing.
