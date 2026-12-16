# Self-Hosted Mandate Authority on Cloudflare (`examples/cloudflare-alchemy`)

A single-tenant Tier 2 Mandate authority you deploy to your own Cloudflare account: one Worker and one SQLite-backed Durable Object, declared in a 37-line [Alchemy](https://alchemy.run) stack. It wraps `@sibylline-labs/mandate` directly and speaks the routes `createAuthorityClient` already calls, so `@sibylline-labs/mandate-mcp` and `@sibylline-labs/mandate-executor` can use it as their online authority.

Tier 1 proofs verify offline and can't count uses or revoke early. This authority adds the shared state for that:

- **JWKS**: `GET /.well-known/jwks.json` serves the ES256 key that signs every `mandate-use+jws` stamp.
- **Issue and attenuate**: roots are minted on your admin bearer. Children must be strictly narrower (`narrows()`, depth, expiry, uses) and are bound to the presenting session.
- **Atomic spend caps**: one use is charged to the node and every ancestor in one SQLite transaction. A `CHECK (uses_spent <= max_uses)` constraint backs the cap in the schema itself.
- **Idempotent spends**: an optional `idempotency_key` spends once. A replay returns the same `use_id`, and reusing the key for a different scope is a `409`.
- **Cascade revocation**: revoking a node ends its whole subtree in one statement.
- **Fail-closed auth**: two bearer tokens, compared in constant time over SHA-256 digests. A missing, malformed or reused secret answers `503` on every route, JWKS included.

## Quickstart

Requires [Bun](https://bun.sh) `>= 1.4` and a Cloudflare account.

```bash
cd examples/cloudflare-alchemy
bun install
bun run keygen        # writes .env: org id, P-256 signing key, admin + agent tokens (mode 0600)
bun run dev           # optional: runs the stack on local workerd, no Cloudflare account needed
bunx alchemy profile edit   # connect your Cloudflare account once
bun run deploy        # deploys and prints the Worker URL
```

`keygen` refuses to overwrite an existing `.env`. Replacing the key or org id strands every handle and stamp you have already issued. Keep `.env` and `.alchemy/` private: Alchemy's local state stores the secrets in plain text, and both paths are gitignored. Run `bun run destroy` to tear everything down, including the stored mandates.

## Routes

| Route | Bearer | Purpose |
|---|---|---|
| `GET /.well-known/jwks.json` | none | Public ES256 key set for `verifyMandateStamp` |
| `POST /v1/mandates/roots` | admin | Mint a root (`{ request, assertion: null }`); a `request_id` mints at most once |
| `POST /v1/mandates/children` | agent or admin | Attenuate a handle into a narrower child |
| `POST /v1/mandates/use` | agent or admin | Spend one use; optional `idempotency_key` |
| `GET /v1/mandates/:id` | admin | Read a node's claims, budget and uses |
| `POST /v1/mandates/:id/revoke` | admin | Revoke a node and its subtree |

Give gateways and agents the **agent** token only. It can attenuate and spend the handles it is given, but it cannot mint roots, read or revoke.

Refusals are RFC 7807 `application/problem+json` with the stable codes in [`docs/ERRORS.md`](../../docs/ERRORS.md) (`widened`, `exhausted`, `revoked`, ...). The authority adds its own codes:

| Code | Status | Meaning |
|---|---|---|
| `unauthorized` / `forbidden` | 401 / 403 | Missing or unknown bearer, or a bearer without access to the route |
| `passkey_unsupported` | 400 | A root request carried a passkey assertion. This authority issues roots on the admin bearer and never ignores a signature it doesn't check |
| `request_replayed` | 409 | The root `request_id` was already minted (the detail names the mandate, so you can revoke it) |
| `idempotency_conflict` | 409 | The `idempotency_key` was used for a different scope on this mandate |
| `insecure_transport` | 403 | Plain `http://` to a non-loopback host |
| `authority_misconfigured` | 503 | A secret is missing or invalid (the Worker log names which one) |

## Wire it up

```ts
import { createAuthorityClient, mandateStampOf, verifyMandateStamp } from "@sibylline-labs/mandate";

const authority = createAuthorityClient({ baseUrl: "https://mandate.example.com", bearerToken: process.env.MANDATE_AGENT_TOKEN });
const spent = await authority.use({ handle, session: "agent-1", scope: "mandate:tool:call?tool=search_docs" });
if (spent._tag === "granted") {
  const check = await verifyMandateStamp(mandateStampOf(spent), await authority.jwks(), { expectedOrgId: "org_01J..." });
}
```

`@sibylline-labs/mandate-mcp` (and `@sibylline-labs/mandate-executor`, which takes the same `online` options):

```ts
import { createMcpMandateMiddleware } from "@sibylline-labs/mandate-mcp";

const mandate = createMcpMandateMiddleware({
  scopeMapper: (tool) => `mandate:tool:call?tool=${tool}`,
  online: {
    client: { baseUrl: "https://mandate.example.com", bearerToken: process.env.MANDATE_AGENT_TOKEN! },
    verifyStamp: { enabled: true, expectedOrgId: "org_01J..." },
  },
});
```

The middleware sends no `idempotency_key`. Call `POST /v1/mandates/use` directly when a retried action must spend once.

## Self-hosted vs. hosted

| | This template | Hosted Mandate authority |
|---|---|---|
| Tenancy | One org, one Durable Object | Multi-tenant org plane |
| Root issuance | Admin bearer you hold | Human passkey ceremonies (push-notified signing) |
| Signers | You | Team signer grants, two-owner ratchet, break-glass veto |
| `request -> sign -> claim` | Not served | Served |
| Audit | `GET /v1/mandates/:id` | Audit UI |
| JWKS, attenuation, spend caps, idempotency, cascade revoke | Yes | Yes |

## Customise

- **Scopes**: set `REGISTRY` in `src/authority.ts` to your own `MandateRegistry`, the same one your gateways verify against.
- **Domain**: add `domain: "mandate.example.com"` to the Worker in `alchemy.run.ts`. The stamp's `iss` is the origin a request arrives on, so pin `expectedIssuer` in verifiers once the domain is fixed.
- **Data location**: the Durable Object is created wherever Cloudflare places it. Use a jurisdiction-restricted namespace if you need one.

## Tests

```bash
bun run typecheck
bun test          # runs alchemy.run.ts under `alchemy dev` on local workerd and drives it over HTTP
```

The suite covers JWKS stamp verification, widening refusals, concurrent spends against an ancestor cap, idempotent replay, cascade revocation, the bearer matrix, `mandate-mcp` wiring and misconfiguration.
