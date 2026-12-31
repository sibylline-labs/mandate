# Defect classes: middleware

What to check on a change to the `middleware-auth` surface in `.claude/surfaces.yml`. Each class comes from the
[threat model](../../THREAT-MODEL.md) or a defect this code has had. Tests are cited by title.

## A1: Unverified path to the tool

**Shape:** a tool call reaches its handler or the upstream server without a verified grant.

**Why it kills:** the tool runs unauthorized, and nothing records that it did.

**Fingerprint:** a `tools/call` inside a JSON-RPC batch forwarded without its own check; a new wrapper that calls the
handler before `verify`; a thrown error or a malformed request treated as "no mandate needed".

**Typical severity:** critical.

**Check mode:** hybrid. `JSON-RPC batch, passthrough, jsonrpc_error mode, lazy constructor, and wrapToolHandler` covers
the existing entry points. A new one needs a reader and its own refusal test.

## A2: Bearer leaked

**Shape:** an `mnd_` handle or `mct_` claim token leaves the middleware.

**Why it kills:** whoever reads it can spend the mandate.

**Fingerprint:** a caught error's message returned without `redactSecrets`; a credential field left in the tool input;
an `X-Mandate` header forwarded upstream.

**Typical severity:** high.

**Check mode:** hybrid. The online tests in `tests/mcp.test.ts` and `tests/executor.test.ts` cover the known routes. A
new error string, log line or header needs a reader.

## A3: Uses undercounted

**Shape:** a call is allowed without charging `max_uses` on every hop, or a live counter is forgotten.

**Why it kills:** a single-use mandate is used many times through sibling children.

**Fingerprint:** a counter keyed by the leaf only; a full store that evicts an unexpired counter; an `await` between the
check and the charge.

**Typical severity:** high.

**Check mode:** deterministic. `tests/offline-uses.test.ts`, run for both packages.
