# @sibylline-labs/mandate-mcp

Pure WebCrypto + Fetch **Mandate Spec v1** authorization middleware for Model Context Protocol (MCP) servers and HTTP JSON-RPC gateways.

Runs identically in Node.js (`>= 20`), Bun, Cloudflare Workers (`workerd` without `nodejs_compat`), and browsers with zero third-party runtime dependencies (`"dependencies": {}`; peer dependency `@sibylline-labs/mandate`).

## Features

- **Standard MCP transport extraction**: reads credentials from `params._meta.mandate` (and `X-Mandate` / `X-Mandate-Proof` / `X-Mandate-Session` HTTP headers) and strips `X-Mandate*` headers before proxying upstream.
- **Two verification tiers**:
  - **Tier 1 offline (`mandate-proof@1`)**: pure WebCrypto WebAuthn + `cnf.jwk` ES256 JWS chain verification and in-process `max_uses` accounting on every hop of the chain (`< 1 ms`, zero network calls). Counters are bounded by `offline.maxLocalUseEntries` (default 10,000); a full verifier refuses with `offline_use_capacity`.
  - **Tier 2 online (`mandate-authority@1`)**: spends `mnd_` bearer handles against any Mandate Authority (`createAuthorityClient` or `createMemoryAuthority`), optionally verifies `MandateStamp` against JWKS, and mints a `sign_url` on missing or exceeded authority.
- **Structured `mandate_required` responses**: returns MCP `isError: true` + `structuredContent` (or JSON-RPC error `-32003`) containing `code`, `scope`, plain-English `description`, and `sign_url` — while redacting any `mnd_` or `mct_` bearer credentials.
- **Drop-in adapters**: `handleToolCall`, `handleJsonRpc` (single + batch), `wrapFetchHandler` (HTTP gateway), and `wrapToolHandler` (`McpServer` tool wrapper).

## Quickstart

```ts
import { createMcpMandateMiddleware } from "@sibylline-labs/mandate-mcp";

const mandate = createMcpMandateMiddleware({
  scopeMapper: (toolName, args) => {
    if (toolName === "issue_refund") {
      return `mandate:tool:call?max_amount=${Number(args.amountCents)}&tool=issue_refund`;
    }
    return null;
  },
  offline: { expectedRpId: "example.com", enrolledRootKeys },
  signUrl: ({ scope }) => `https://signer.example.com/sign?scope=${encodeURIComponent(scope)}`,
});

const guardedFetch = mandate.wrapFetchHandler(upstreamMcpHandler);
```

`offline.enrolledRootKeys` lists the P-256 public JWKs of the passkeys your users enrolled, or is a function that looks them up per root. A root signed by any other key is refused with `root_key_not_enrolled` and charges no use. **With no keys configured, every offline proof is refused.** `offline.allowUnenrolledRoot: true` accepts any passkey instead, so anyone who can call a tool can grant themselves any scope: use it only for demos. Versions up to 0.4 accepted any passkey, so set `enrolledRootKeys` when you upgrade.

Full specification and examples: https://github.com/sibylline-labs/mandate
