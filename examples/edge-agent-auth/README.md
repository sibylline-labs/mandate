# Edge Agent Auth & Browser PoP Quickstart

Standalone zero-dependency Fetch / Cloudflare Worker edge verifier demonstrating **Mandate v1 HTTP Request Proof-of-Possession** (`X-Mandate-Proof` + `X-Mandate-Pop`) with `CORE_MANDATE_REGISTRY`.

## What It Demonstrates

1. **Passkey Root -> Attenuated Read-Only Agent Browser**: A human signs a root mandate (`UP=1, UV=1`) allowing `DELETE,GET,POST` under `url:api.bank.example/v1` and `browser:act?ops=write`, then an orchestrator monotonically narrows it to a read-only Agent Browser (`GET` under `url:api.bank.example/v1/accounts` + `browser:act?ops=read`) bound to an ephemeral `cnf.jwk` key.
2. **Authorized Request (`200 OK`, `< 1 ms` steady-state WebCrypto)**: Verifies WebAuthn ES256 root, attenuation chain, leaf `cnf.jwk` ES256 `mandate-pop+jws`, exact method/origin/path/query, freshness window, and `ReplayStore`.
3. **Anti-Fraud Refusals**:
   - Unsigned bot -> `401 missing_proof`
   - Stolen proof without `X-Mandate-Pop` -> `401 missing_pop`
   - Stolen proof signed by attacker's key -> `401 pop_invalid_signature`
   - Exact `X-Mandate-Pop` replay -> `401 pop_replayed`
   - PoP replayed on another path -> `401 pop_request_mismatch`
   - Out-of-scope write (`POST /v1/transfers`) or path (`GET /v1/admin/keys`) -> `403 not_covered`
   - Tampered `UV=0` assertion -> `401 user_verification_required`
   - Valid root signed by a passkey nobody enrolled -> `401 root_key_not_enrolled`

## Run Locally (`< 10 seconds`, Node >= 20)

```bash
npm install
npm start
```

## Deploy to Cloudflare Workers (`zero nodejs_compat`)

`worker.mjs` uses only standard Fetch + WebCrypto APIs and exports a standard module Worker (`export default { fetch }`):

Deploy with the Cloudflare CLI (`cf`). [`cloudflare.config.ts`](cloudflare.config.ts) sets the Worker name, compatibility date and entrypoint, and [`vite.config.ts`](vite.config.ts) builds it with the Cloudflare Vite plugin. `cf` needs a current Node.js LTS or latest release and does not run on Bun.

```bash
npm install -D cf@^1 @cloudflare/vite-plugin@^2 vite
npx cf auth login
npx cf deploy --dry-run   # build and check without uploading
npx cf deploy
```

The default export has no enrolled passkeys, so it refuses every request. Export `createEdgeAgentGuard({ enrolledRootKeys, ... })` with the public JWKs your users enrolled, or a function that looks them up, before you send it traffic.

For multi-POP production replay prevention, pass a Durable Object or KV-backed `ReplayStore` into `createEdgeAgentGuard({ replayStore })`.
