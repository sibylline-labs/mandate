# `@sibylline-labs/mandate-payments`

Zero-dependency, pure-WebCrypto **Mandate Spec v1** payment-rail adapters for **Crossmint Agent Cards / Agent Checkouts** and **AgentCard virtual cards**.

Runs identically in **Node.js (`>= 20`)**, **Bun**, **Cloudflare Workers (`workerd` without `nodejs_compat`)**, and **browsers** with `"dependencies": {}` (peer dependency: `@sibylline-labs/mandate`).

## Features

- **`PAYMENT_MANDATE_REGISTRY` (`payments:spend`)**: Monotonic `narrows()` containment across `max` (`int <=`), `currency` (`set ⊆`), `merchant` (`ref`), and optional `rail` (`agentcard`, `crossmint`) while keeping `@sibylline-labs/mandate` core rail-agnostic.
- **Unified `createPaymentMandateGate`**:
  - Tier 1 offline WebAuthn root + delegation chains (`verifyOfflineProof`)
  - Per-request ES256 HTTP Proof-of-Possession bound to leaf `cnf.jwk` (`verifyHttpRequest` / `signPaymentRequest`)
  - Tier 2 online Authority spend + JWKS `MandateStamp` verification (`createAuthorityClient` / `createMemoryAuthority`)
  - Per-hop cumulative spend ceilings across root and every attenuated sub-agent link
  - Write-reconcile-key-first `Idempotency-Key` tracking before upstream `fetch()` calls
  - Cascading `revokeRoot()` cancelling every active Crossmint order intent / checkout run and AgentCard virtual card
- **Crossmint adapter (`createCrossmintPaymentAdapter`)**:
  - Pure-WebCrypto RS256 JWKS custom JWT auth provider (`createRs256JwtAuthProvider`, `generateRs256KeyPair`, `exportRs256Jwks`) plus arbitrary `getUserJwt` hook
  - Embeds verified Mandate digest & scope in `description` (`<= 10,000` chars, respecting Crossmint's closed top-level schema)
  - `createOrderIntent`, `getOrderIntent`, `mintCredential` (non-retryable `409 ORDER_INTENT_CREDENTIAL_ALREADY_ISSUED` handling), `revokeOrderIntent` (`DELETE`), `startCheckoutRun`, `getCheckoutRun`, `submitCheckoutPayment`, `cancelCheckoutRun`
- **AgentCard `/api/v2` adapter (`createAgentCardPaymentAdapter`)**:
  - Built-in OAuth2 client credentials (`createAgentCardOAuthProvider`, `POST /api/v2/oauth/token`) with 1h JWT caching, refresh skew, and single-flight deduplication (or `getAccessToken` / static `accessToken`)
  - `getApiInfo` (`GET /api/v2`), `issueCard` (`POST /api/v2/cards` supporting synchronous `Card` and `202 Accepted` async `card_funding` + `collectPendingCard`), `getCard`, `listCards`, `getCardCredentials` (`GET /api/v2/cards/:card_id/credentials`, plus `getCardDetails` alias), `closeCard` (`POST /api/v2/cards/:card_id/close` + cascade `revokeRoot()`), `getCompanyWallet`, `testFundCompanyWallet`, and `testChargeCard`
- **PCI & Secret Redaction (`redactPaymentValue`, `redactPaymentHeaders`)**: Masks card numbers, CVCs (`last4: null` when `< 12` chars), cryptograms, JWTs, API keys, `client_secret`, and Mandate `mnd_`/`mct_` bearers.

## Install

```bash
npm install @sibylline-labs/mandate @sibylline-labs/mandate-payments
```

## Quickstart

```ts
import {
  buildPaymentScope,
  createAgentCardPaymentAdapter,
  createCrossmintPaymentAdapter,
  createPaymentMandateGate,
  createRs256JwtAuthProvider,
  generateRs256KeyPair,
} from "@sibylline-labs/mandate-payments";

const gate = createPaymentMandateGate({
  offline: { expectedRpId: "payments.example", expectedOrigin: "https://payments.example" },
  expectedRequestOrigin: "https://pay-proxy.example",
  requirePop: true,
});

const rsa = await generateRs256KeyPair();
const auth = createRs256JwtAuthProvider({
  issuer: "https://auth.payments.example/mandate",
  kid: "rs256-1",
  privateKey: rsa.privateKey,
  publicKey: rsa.publicKey,
  subject: "buyer-1",
});

const crossmint = createCrossmintPaymentAdapter({
  gate,
  apiKey: process.env.CROSSMINT_API_KEY!,
  environment: "staging",
  getUserJwt: () => auth.getUserJwt(),
});

const agentCard = createAgentCardPaymentAdapter({
  gate,
  clientId: process.env.AGENTCARD_CLIENT_ID!,
  clientSecret: process.env.AGENTCARD_CLIENT_SECRET!,
});

// Root scope: GBP 15.00 ceiling across sub-agents
const rootScope = buildPaymentScope({ maxCents: 1500, currency: "GBP" });
```

See [`examples/payment-rails/README.md`](../../examples/payment-rails/README.md) for the complete runnable dry-run and live-credentials quickstart.

## License

MIT — see [LICENSE](LICENSE).
