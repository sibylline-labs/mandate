# MCP JSON-RPC Gateway Quickstart (`examples/mcp-gateway`)

Put passkey-verified Mandate authorization in front of any MCP JSON-RPC 2.0 HTTP server in under 2 minutes with `@sibylline-labs/mandate-mcp` — zero external accounts, zero third-party runtime dependencies.

## Prerequisites

- **Node.js `>= 20`** (uses native WebCrypto + Fetch API + `node:http`)

## Run in 60 Seconds

```bash
npm install @sibylline-labs/mandate @sibylline-labs/mandate-mcp
npm start
```

## What It Demonstrates

`server.mjs` boots a real local MCP JSON-RPC 2.0 HTTP server on an ephemeral `127.0.0.1` port and wraps it with `createMcpMandateMiddleware(...).wrapFetchHandler(upstream)`. `index.mjs` drives seven live `fetch()` JSON-RPC calls against it:

1. **`tools/list` pass-through**: Discovery requests bypass authorization unchanged.
2. **Missing Mandate refusal**: Calling `issue_refund` with no credential returns a structured MCP tool error (`isError: true`, `error: "mandate_required"`, `code: "missing_mandate"`, `sign_url`) without invoking upstream (`upstreamCalls = 0`).
3. **Tier 1 proof in `_meta.mandate`**: A passkey-signed offline proof verifies in `< 1 ms` and forwards the tool call upstream.
4. **Tier 1 proof in `X-Mandate-Proof` header**: Verifies from HTTP headers and confirms **zero** `x-mandate*` headers are forwarded to the upstream server.
5. **Scope bounds enforcement**: Calling `$500 USD` with a `$100 USD` Mandate is refused (`not_covered`) with a `sign_url` escalation link.
6. **Fail-closed tamper check**: A 1-byte signature mutation returns `invalid_signature` with `sign_url: null` and never reaches upstream.
7. **Tier 2 online spend**: Sending an `mnd_` bearer handle in `X-Mandate` spends atomically via `createMemoryAuthority`, verifies the JWKS `MandateStamp`, strips `X-Mandate` before upstream, refuses a second spend (`exhausted`), and never echoes the bearer handle.

The gateway accepts roots only from the passkeys passed as `enrolledRootKeys`. With none, it refuses every offline proof (`root_key_not_enrolled`).

## Wire Formats Supported

- **MCP `_meta`**: `params._meta.mandate` (Tier 1 proof JSON object or Tier 2 `mnd_` handle string)
- **HTTP Headers**: `X-Mandate-Proof: <base64url-json>` (Tier 1) or `X-Mandate: <mnd_handle>` + optional `X-Mandate-Session` (Tier 2)

To deploy on Cloudflare Workers, Deno, Bun, or any Fetch-based edge runtime, export `middleware.wrapFetchHandler(upstreamFetch)` directly — `@sibylline-labs/mandate-mcp` imports zero Node built-ins.
