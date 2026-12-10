# Mandate Pay — Turnkey Executor App Template (`examples/mandate-pay`)

A forkable, passkey-authorized payment and data-read guardrail app for [Executor](https://executor.sh), built with `@sibylline-labs/mandate`, `@sibylline-labs/mandate-executor`, and `@sibylline-labs/mandate-payments`.

Works out of the box on **both Local Executor (`http://<app>.localhost:<port>`) and Hosted Executor Cloud (`https://<app>.<org>.executor.website`)** with zero external accounts required to run the Touch ID ceremony, topic-scoped data-read gate, and live attack-proof lab.

---

## 3-Command Local Executor Quickstart (Zero Cloud Account Needed)

Ensure your `package.json` `"apps"` version matches your installed Executor runtime (`executor apps framework` prints the exact version).

```bash
# 1. Start Local Executor (or skip if already running)
executor serve

# 2. Create the app from this directory
executor apps create --name "mandate-pay" --files ./examples/mandate-pay

# 3. Deploy & open the app in the Local Executor dashboard
executor apps deploy --app <app-id> --files ./examples/mandate-pay
```

Then click **Open app** in the Local Executor UI (at `http://mandate-pay.localhost:<port>`).

---

## Zero-Account Compound Touch ID Demo & 1-Click Attack Lab

Immediately after deploying — with **no Crossmint or AgentCard credentials linked** — you can exercise the full cryptographic authorization and enforcement stack:

1. **Authorize tab — Compound Touch ID (or Simulated Key) Ceremony:**
   - Select **Compound Travel + Buy** (`mandate:brief:read?topic=topic:travel` + `mandate:payments:spend?currency=GBP&max=2000`).
   - Enroll and sign with **Touch ID** (WebAuthn ES256 over `window.location.hostname`, works on both `http://*.localhost` and `https://*.executor.website`) or **Simulated key** (ephemeral WebCrypto P-256 WebAuthn assertion for headless environments).
   - Click **Child A: Brief only** or **Child B: Spend only** to mint monotonically attenuated `mandate-link+jws` child proofs signed with the ephemeral `cnf.jwk` holder key.
2. **Audit & Demo Lab tab — Compound `brief:read` Gate & Attack Proof Suite:**
   - Read `travel-london-dec` using a Travel Mandate while confirming `payroll-q4` (`topic:finance/payroll-q4`) and `board-deck` (`topic:confidential/board-deck`) are blocked with `not_covered` at `0 upstream calls`.
   - Click **Run proof suite** (`mandate.simulateAttack`) to run 4 live negative proofs through `verifyOfflineProof`, `attenuateOfflineProof`, and `PaymentGate`:
     - Cap widening (`GBP 15.00 -> GBP 35.00`) -> `widened` (`0 upstream calls`)
     - Cross-topic brief read (`payroll-q4` with travel child) -> `not_covered` (`0 upstream calls`)
     - 1-byte tampered WebAuthn ES256 signature -> `invalid_signature` (`0 upstream calls`)
     - Cumulative over-cap draw (`GBP 12.00 + GBP 9.00 > GBP 20.00`) -> `cap_exceeded` (`0 upstream calls`)
3. **Header Kill-Switch (`Revoke root`):**
   - Atomically marks the root and all attenuated children revoked in SQLite (`active_mandates`) and cascades cancellation to any active Crossmint checkouts or AgentCard virtual cards.

---

## Optional: Link Payment Rails in Executor Accounts

Open the app's **Accounts** tab in Executor to connect live or sandbox payment rails:

### Crossmint (Agent Cards & Agent Checkouts)
Link the **Crossmint** (`crossmint`) account with:
- `environment`: `"production"` or `"staging"`
- `clientApiKey`: publishable Crossmint client key (`ck_production_...` or `ck_staging_...`)
- `serverApiKey` *(optional)*: server key (`sk_...`) for server-lane Agent Checkout calls
- `jwtIssuer`, `jwtKid`, `jwtPrivateJwk`: RS256 custom external JWT issuer config (your RS256 private JWK stays strictly server-side inside Executor; only short-lived buyer JWTs reach the browser)
- `origin` *(optional)*: explicit `Origin` header override sent to Crossmint

Switch between isolated buyer profiles (`buyer-1`, `buyer-2`, or any custom handle) in **Cards & Vault** to isolate buyer JWT `sub` claims and stored Mandates.

### AgentCard v2 (Virtual Cards)
Link the **AgentCard** (`agentcard`) OAuth2 client account with:
- `clientId`: AgentCard v2 OAuth2 `client_id`
- `clientSecret`: AgentCard v2 OAuth2 `client_secret` (`acs_...`)
- `userId`: default cardholder/user ID (`usr_...` or `ch_...`)

Health-checks live against `GET /api/v2` and gates every `POST /api/v2/cards` virtual card issuance with Mandate cumulative caps, `Idempotency-Key` protection, and automatic PAN/CVC redaction.

### Mandate Authority *(Optional Custom Domain Pin)*
Leave unlinked for Local Executor (`localhost` / `*.localhost`) and Hosted Executor Cloud (`*.executor.website`). Link `mandateAuthority` only if you want to pin a custom self-hosted WebAuthn `expectedRpId`, exact `expectedOrigin`, or an online Tier 2 `authorityUrl`.

---

## Point Your Coding Agent at Local Executor MCP

Mandate Pay bundles an agent operating contract at [`skills/mandate-pay/SKILL.md`](skills/mandate-pay/SKILL.md). Once your IDE/agent (Claude Code, OpenCode, or Cursor) is connected to your local Executor MCP endpoint (`http://127.0.0.1:<port>/mcp`), your agent can invoke:

- `tools["mandate-pay"].status({})` — inspect linked rails, active buyer handle, active Mandates, and audit trail
- `tools["mandate-pay"].brief.listTopics({})` / `tools["mandate-pay"].brief.read({ topic })` — Mandate-gated brief reads
- `tools["mandate-pay"].mandate.simulateAttack({})` — run the 4-case cryptographic negative-proof suite
- `tools["mandate-pay"].crossmint.*` / `tools["mandate-pay"].agentcard.*` — Mandate-gated checkouts and virtual cards

---

## Deploy to Hosted Executor Cloud

```bash
executor login
executor apps create --name "mandate-pay" --files ./examples/mandate-pay
executor apps deploy --app <app-id> --files ./examples/mandate-pay
```

Unpinned WebAuthn verification automatically accepts your deployed `https://mandate-pay.<your-org>.executor.website` origin.
