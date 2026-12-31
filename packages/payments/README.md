# `@sibylline-labs/mandate-payments`

Zero-dependency, pure-WebCrypto **Mandate Spec v1** payment-rail adapters for **Crossmint Agent Cards / Agent Checkouts** and **AgentCard virtual cards**.

Runs identically in **Node.js (`>= 20`)**, **Bun**, **Cloudflare Workers (`workerd` without `nodejs_compat`)**, and **browsers** with `"dependencies": {}` (peer dependency: `@sibylline-labs/mandate`).

## Features

- **`PAYMENT_MANDATE_REGISTRY` (`payments:spend`)**: Monotonic `narrows()` containment across `max` (`int <=`), `currency` (`set ⊆`), `merchant` (`ref`), `mcc` (`set ⊆`), and optional `rail` (`agentcard`, `crossmint`) while keeping `@sibylline-labs/mandate` core rail-agnostic.
- **Unified `createPaymentMandateGate`**:
  - Tier 1 offline WebAuthn root + delegation chains (`verifyOfflineProof`)
  - Per-request ES256 HTTP Proof-of-Possession bound to leaf `cnf.jwk` (`verifyHttpRequest` / `signPaymentRequest`)
  - Tier 2 online Authority spend + JWKS `MandateStamp` verification (`createAuthorityClient` / `createMemoryAuthority`), with every hop of the line charged and no use spent on a request the gate can refuse
  - Per-hop cumulative spend ceilings and offline `max_uses` across root and every attenuated link: an agent and its sub-agents share one budget
  - Write-reconcile-key-first `Idempotency-Key` tracking before upstream `fetch()` calls
  - Cascading `revokeRoot()` cancelling every active Crossmint order intent / checkout run and AgentCard virtual card
- **Crossmint adapter (`createCrossmintPaymentAdapter`)**:
  - Pure-WebCrypto RS256 JWKS custom JWT auth provider (`createRs256JwtAuthProvider`, `generateRs256KeyPair`, `exportRs256Jwks`) plus arbitrary `getUserJwt` hook
  - Embeds verified Mandate digest & scope in `description` (`<= 10,000` chars, respecting Crossmint's closed top-level schema)
  - `createOrderIntent`, `getOrderIntent`, `mintCredential` (non-retryable `409 ORDER_INTENT_CREDENTIAL_ALREADY_ISSUED` handling), `revokeOrderIntent` (`DELETE`), `startCheckoutRun`, `getCheckoutRun`, `submitCheckoutPayment`, `cancelCheckoutRun`
- **AgentCard `/api/v2` adapter (`createAgentCardPaymentAdapter`)**:
  - Built-in OAuth2 client credentials (`createAgentCardOAuthProvider`, `POST /api/v2/oauth/token`) with 1h JWT caching, refresh skew, and single-flight deduplication (or `getAccessToken` / static `accessToken`)
  - `getApiInfo` (`GET /api/v2`), `issueCard` (`POST /api/v2/cards` supporting synchronous `Card` and `202 Accepted` async `card_funding` + `collectPendingCard`), `getCard`, `listCards`, `getCardCredentials` (`GET /api/v2/cards/:card_id/credentials`, plus `getCardDetails` alias), `closeCard` (`POST /api/v2/cards/:card_id/close` + cascade `revokeRoot()`), `getCompanyWallet`, `testFundCompanyWallet`, and `testChargeCard`
- **JIT card authorizer (`createCardAuthorizer`)**: approves or declines one ISO 8583 card authorization against the cardholder's passkey mandate, holds the funds atomically, and signs a receipt a person can read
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
  // Public JWKs of the passkeys your buyers enrolled. With none, every offline and HTTP PoP credential is refused.
  offline: { expectedRpId: "payments.example", expectedOrigin: "https://payments.example", enrolledRootKeys },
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

### Online sub-agents

A grant from an online Authority names the root and the presented mandate, not the mandates between them. Pass their claims, root first, so the gate can charge every cap. Each `claims` object is what the Authority returned when that mandate was minted; the gate checks them against the grant.

```ts
const credential = { kind: "online", handle: agent.handle, session, line: [root.claims, team.claims, agent.claims] } as const;
```

Without `line`, the gate asks the Authority through `readLeaf` (`createAuthorityClient` has it). That is enough for a root, and for a direct child of a root you gave to `gate.registerRootCap`. Register every `payments:spend` scope the root signed; each one is enforced. Everything else is refused with [`line_unverified`](../../docs/ERRORS.md#line_unverified) before a use is spent.

## JIT card authorization

Use this when you issue cards and your processor asks you to approve each purchase in real time. The cardholder signs a mandate once with a passkey; every purchase is then checked against it.

```ts
import { buildPaymentScope, createCardAuthorizer, createMemorySpendHoldStore } from "@sibylline-labs/mandate-payments";

// What the cardholder signs: up to USD 50.00 in total, at grocery merchants only.
const scope = buildPaymentScope({ maxCents: 5000, currency: "USD", mcc: ["5411", "5499"] });

const authorizer = createCardAuthorizer({
  expectedRpId: "cards.example",
  expectedOrigin: "https://cards.example",
  holds: createMemorySpendHoldStore(),
  receiptKey: { kid: "receipts-1", privateKey: receiptSigningKey },
  holdTimeoutMs: 80,
});

const decision = await authorizer.authorize({
  proof: storedMandateForThisCard,
  enrolledPasskeys: passkeysEnrolledByThisCardholder,
  request: {
    authorizationId: "auth_01",
    amountCents: 1299,
    currency: "USD",
    mcc: "5411",
    merchantName: "Corner Shop",
  },
});

decision.responseCode; // "00", ready for ISO 8583 DE39
decision.statement; // Approved 12.99 USD at "Corner Shop" (category 5411) on ..., within the mandate's 50.00 USD limit. ...
decision.receipt; // the same decision as a signed JWS; check it with verifyCardReceipt()
```

`request` also accepts a decoded ISO 8583:1987 message, `{ mti: "0100", fields: { "4": "000000001299", ... } }`. Decoding the bitmap is left to your processor library.

What to know before going live:

- **You supply the cardholder's passkeys.** A proof carries its own public key, so a valid signature does not show who signed it. Load `enrolledPasskeys` from your enrollment records, never from the proof.
- **A card purchase has no proof-of-possession.** Whoever can use the card can spend within the mandate. Store each mandate with the card it was signed for.
- **`max` is cumulative.** It caps the total of all live holds and captured spend for that scope, at every hop of a delegation chain. A scope that allows several currencies adds their minor units together.
- **Several merchants need several scopes.** `merchant` holds one ref, and each scope has its own limit. A purchase counts against every scope that describes it, so `max=2000` for anything plus `max=1000` for groceries allows 2000 in total and 1000 at grocers. Scopes that differ only in `max` are one limit, the largest.
- **What a purchase leaves out counts against it.** A purchase with no merchant or category is charged to every scope that names one, because it might be there. The payment gate never states a category, so a small `mcc` scope limits all of its payments. State the merchant, or sign category limits only for cards.
- **A late hold is undone.** When the store answers after `holdTimeoutMs`, the purchase has already been declined, so the authorizer withdraws the hold and its use through the store's `abort`. On Cloudflare Workers pass `waitUntil: (work) => ctx.waitUntil(work)`, or that work may stop when you respond.
- **Retransmissions are safe.** The same `authorizationId` and purchase returns the original hold instead of taking a second one.

### Durable holds

`createMemorySpendHoldStore` lives in one process and forgets on restart. In production, keep the holds in a SQLite Durable Object, one per mandate root:

```ts
import { DurableObject } from "cloudflare:workers";
import { createSqlSpendStore } from "@sibylline-labs/mandate";
import { createCardAuthorizer, createLedgerSpendHoldStore, type SpendHoldRequest } from "@sibylline-labs/mandate-payments";

export class CardHolds extends DurableObject {
  holds = createLedgerSpendHoldStore({ store: createSqlSpendStore(this.ctx.storage) });

  reserve(request: SpendHoldRequest) {
    return this.holds.reserve(request);
  }
  abort(rootId: string, authorizationId: string) {
    return this.holds.abort(rootId, authorizationId);
  }
  capture(rootId: string, authorizationId: string, amountCents?: number) {
    return this.holds.capture(rootId, authorizationId, amountCents);
  }
}

// In the Worker that answers the processor:
const holdsOf = (rootId: string) => env.CARD_HOLDS.get(env.CARD_HOLDS.idFromName(rootId));
const authorizer = createCardAuthorizer({
  // ...the options shown above, with
  holds: {
    reserve: (request) => holdsOf(request.rootId).reserve(request),
    abort: (rootId, authorizationId) => holdsOf(rootId).abort(rootId, authorizationId),
  },
  waitUntil: (work) => ctx.waitUntil(work),
});
```

Both stores run on the [spend ledger](../../docs/ARCHITECTURE.md#spend-holds) in `@sibylline-labs/mandate`, so they follow the same rules:

- `capture` and `release` return `true` only for the call that did the work, so a repeated webhook cannot settle twice.
- A lapsed hold can no longer be captured, because its amount may already be held for another purchase. If you clear late, set `holdTtlSeconds` to cover it (at most 31 days; a longer value is shortened, and the decision reports the real expiry).
- `revokeRoot` declines every later purchase and ends the root's live holds, so capture anything you still intend to settle first.
- A use counts when a purchase is approved and stays spent if the hold is released or lapses. Only `abort` gives one back.

Any other `SpendHoldStore` works too. Its `reserve` must check revocation, check every cap and every hop's use count, and record the hold as one atomic step. A hop with several matching caps appears once per cap in `hops`; count its use once. Add `abort` too, or a hold that lands late keeps its money until it lapses.

### Latency

`bun run bench:card` fails unless pure verification stays under 10 ms at p99, and a full authorization in workerd with a persisted Durable Object hold stays under 100 ms at p99. CI runs it on every pull request. The run is on loopback, so add your own network distance between the processor, the Worker, and the Durable Object.

See [`examples/payment-rails/README.md`](../../examples/payment-rails/README.md) for the complete runnable dry-run and live-credentials quickstart.

## License

MIT — see [LICENSE](LICENSE).
