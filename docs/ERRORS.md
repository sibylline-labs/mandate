# Error Codes Reference

Every verification, attenuation, authority, and CLI failure returns a stable snake_case code. Bearer handles (`mnd_`) and claim tokens (`mct_`) are never included in error messages.

## Authority Refusal Codes

### `agent_root`
A root mandate requires a verified human passkey assertion over the canonical root request digest; an agent principal or invalid assertion was supplied.
**Fix:** Perform a WebAuthn passkey ceremony as a human principal over `rootRequestDigest(request)`.

### `widened`
A child mandate attempted to widen scopes, extend `exp`, increase `max_uses`, fail to decrease `max_depth`, or claim an unpinned principal relative to its parent.
**Fix:** Narrow every parameter (`narrowsAll(parent.scopes, child.scopes)`), keep `child.exp <= parent.exp`, `child.max_depth < parent.max_depth`, and `child.max_uses <= remaining`.

### `mandate_out_of_path`
The mandate handle is bound to a different session than the caller presenting it.
**Fix:** Present the handle from the session that first bound it, or mint a new child mandate for the target session.

### `revoked`
The mandate node or one of its ancestors was revoked.
**Fix:** Request a fresh mandate from a human signer.

### `expired`
The mandate root, delegation link, or request is past its `exp` timestamp (`now >= exp`).
**Fix:** Mint a new mandate with a future `exp`.

### `not_covered`
None of the leaf mandate's scopes cover the requested action scope under `narrows()`.
**Fix:** Request an action within the granted scope, or obtain a mandate whose scope covers the requested verb and parameters.

### `exhausted`
The mandate node or one of its ancestors has zero remaining uses (`mandateRemainingUses(chain) === 0`).
**Fix:** Obtain a new mandate with additional use budget.

### `unknown_mandate`
The presented handle is malformed, belongs to another tenant, or matches no known mandate node.
**Fix:** Verify the handle value and authority target URL.

## Request Lifecycle Refusal Codes

### `unknown_request`
The request ID or claim token does not match any request in the tenant.
**Fix:** Check the request ID and `mandate-claim-token` header value.

### `request_expired`
The pending or signed request passed its `expires_at` deadline before signing or claiming.
**Fix:** Create a new root mandate request.

### `already_signed`
The request was already signed by a human signer.
**Fix:** Proceed to claim the signed request instead of signing again.

### `already_claimed`
The one-time claim token for this request has already been redeemed.
**Fix:** Use the handle returned by the first claim, or create a new request if the handle was lost.

## Spend Hold Refusal Codes

Returned by `createSpendLedger` (`reserve`, `capture`, `release`). A ledger also returns `revoked` and `expired` from the authority codes above, and `cap_exceeded` and `idempotency_conflict`, described under the payment adapter codes.

### `invalid_spend`
An amount is not a positive safe integer of minor units, the TTL or `idempotency_key` is out of bounds, or the plan's budgets are malformed or disagree with the cap already recorded for that scope.
**Fix:** Build the plan with `planSpend`, pass whole minor units, and use a 1-255 character key without bearer tokens.

### `unknown_hold`
No hold has this id, or it belongs to a different mandate than the one presented.
**Fix:** Use the `hold_id` that `reserve` returned. If that response was lost, call `reserve` again with the same `idempotency_key`.

### `hold_not_active`
The hold was already captured or released, and this call asks for something different.
**Fix:** Read the hold to see how it ended. Reserve again under a new `idempotency_key` if more money must move.

### `hold_expired`
The hold passed its `expires_at` before it was captured, so its money went back to the cap.
**Fix:** Do not move the money. Reserve again under a new `idempotency_key`.

### `capture_exceeds_hold`
The capture asks for more than the hold reserved. The hold stays active.
**Fix:** Capture at most the held amount, or release the hold and reserve the larger one.

## Offline Verification Error Codes

### `invalid_format`
The proof bundle is not an object or does not declare a supported version (`mandate-proof@1` or `mandate-offline-proof@1`).
**Fix:** Supply a valid Mandate Spec v1 proof JSON document.

### `invalid_structure`
Required structural fields on the root, WebAuthn assertion, or delegation link are missing or out of contract bounds, or the bundle carries a key the wire schema does not declare (on the proof, root, request, `cnf`, `principal`, public JWK, link payload, or link header).
**Fix:** Ensure the proof conforms to the Mandate v1 wire schema and field maxima. Express constraints as scope parameters; an extra claim such as `nbf` or `aud` is refused, never ignored.

### `digest_mismatch`
A declared digest (such as `statement_sha256`) does not match the SHA-256 of the canonical payload bytes.
**Fix:** Re-generate the bundle without mutating the signed payload.

### `invalid_client_data`
`clientDataJSON` is not valid base64url-encoded UTF-8 JSON.
**Fix:** Supply an unmodified WebAuthn `clientDataJSON` payload.

### `invalid_client_data_type`
`clientData.type` is not `"webauthn.get"`.
**Fix:** Use a WebAuthn authentication (`navigator.credentials.get`) assertion rather than a registration response.

### `challenge_mismatch`
`clientData.challenge` does not match the base64url SHA-256 of `canonicalJson(root.request)`.
**Fix:** Sign the exact canonical root request digest without mutating fields after display.

### `origin_mismatch`
`clientData.origin` does not equal the pinned `expectedOrigin`.
**Fix:** Sign on the expected relying-party origin or pass the matching `expectedOrigin`.

### `invalid_authenticator_data`
`authenticatorData` is not valid base64url or is shorter than the 37-byte WebAuthn minimum.
**Fix:** Supply unmodified WebAuthn `authenticatorData` bytes.

### `user_presence_required`
The WebAuthn authenticator data `UP` flag (bit 0) is not set.
**Fix:** Require physical user presence during the passkey ceremony.

### `user_verification_required`
The WebAuthn authenticator data `UV` flag (bit 2) is not set.
**Fix:** Enforce `userVerification: "required"` during passkey authentication.

### `rp_id_mismatch`
`authenticatorData[0..32]` does not match `SHA-256(rpId)`.
**Fix:** Verify the proof against the relying party ID that created the assertion.

### `invalid_public_key`
A P-256 public JWK is malformed, missing coordinates, uses an unsupported curve/key type, or includes private key material where only public JWK is expected.
**Fix:** Supply a valid EC P-256 public JWK (`kty: "EC"`, `crv: "P-256"`, 32-byte `x` and `y`).

### `invalid_signature`
An ECDSA P-256 WebAuthn or JWS signature failed cryptographic verification or ASN.1 DER parsing.
**Fix:** Ensure the payload and signature were not tampered with and match the declared public key. WebAuthn signatures must be ASN.1 DER, as authenticators emit them; for a signer that emits 64-byte raw P1363, convert with `p1363ToDer()` or pass `allowRawP1363: true`.

### `bad_jws`
A compact JWS does not have three valid base64url segments or valid JSON header/payload, or its header carries `crit`.
**Fix:** Supply a well-formed RFC 7515 compact JWS (`header.payload.signature`).

### `unsupported_alg`
A JWS header specifies an algorithm other than `"ES256"` or an unexpected `typ`.
**Fix:** Sign links and attestations with ES256 (ECDSA P-256 with SHA-256) and the required `typ` header.

### `chain_link_broken`
A child link's `parent_digest` does not equal the canonical SHA-256 digest of its parent hop. For an online payment, `line` is not the unbroken line of the presented mandate.
**Fix:** Re-chain the child link against the exact parent payload. For an online payment, pass the `claims` exactly as the Authority returned them, root first.

### `depth_exceeded`
The chain contains more delegation links than allowed by `root.request.max_depth` or a parent's remaining `max_depth`.
**Fix:** Stay within the parent's `max_depth` budget or request a root with sufficient depth.

### `direct_root_only`
A scope naming a direct-root-only verb had `max_depth > 0` or was delegated through a child link.
**Fix:** Sign direct-root-only verbs directly with a passkey root using `max_depth: 0` and zero links.

### `scope_unregistered`
A scope literal is non-canonical, fails grammar bounds, contains a bearer prefix, or names a verb/parameter outside the active registry.
**Fix:** Canonicalize the scope and verify it against the configured `MandateRegistry`.

### `missing_cnf_jwk`
A delegation link was presented, but its parent hop did not bind a `cnf.jwk` ephemeral public key.
**Fix:** Include `cnf: { jwk }` in the parent request/link before delegating further.

### `root_key_not_enrolled`
The root's signature is valid, but the passkey that made it is not in `enrolledRootKeys`, or no keys are configured. A key lookup that throws or does not return a list refuses the same way. No use is charged. `createCardAuthorizer` checks `enrolledPasskeys` and declines with `05`.
**Fix:** Configure the passkeys your users enrolled with you, or ask an enrolled user to sign the mandate. Never take the keys from the proof itself. Set `allowUnenrolledRoot: true` (CLI: `--allow-unenrolled-root`) only where the result grants nothing.

### `argv_sha256_mismatch`
In `mandate exec`, the pinned `argv_sha256` parameter in `--scope` does not match `sha256Hex(canonicalJson([cmd, ...args]))`.
**Fix:** Execute the exact command and arguments pinned by the mandate scope.

## HTTP Proof-of-Possession Error Codes

Returned by `verifyHttpRequest()` in addition to offline verification error codes.

### `missing_proof`
The HTTP request did not include an `X-Mandate-Proof` header (and no `proof` override was passed to `verifyHttpRequest`).
**Fix:** Attach a valid `mandate-proof@1` bundle in `X-Mandate-Proof` (base64url-encoded canonical JSON or single-line JSON).

### `missing_pop`
The HTTP request carried `X-Mandate-Proof`, but omitted the `X-Mandate-Pop` proof-of-possession header (and no `pop` override was passed).
**Fix:** Sign the outgoing HTTP request with `signHttpRequest()` using the leaf mandate's `cnf.jwk` private key and attach `X-Mandate-Pop`.

### `invalid_pop`
The `X-Mandate-Pop` compact JWS is malformed, exceeds size bounds, declares an algorithm other than `"ES256"` or `typ` other than `"mandate-pop+jws"`, omits/corrupts required PoP claims (`v: 1`, `method`, `origin`, `path`, `query`, `iat`, `jti`, `chain_digest`), or carries an undeclared claim or header member.
**Fix:** Generate `X-Mandate-Pop` with `signHttpRequest()` over the exact HTTP request parameters.

### `pop_invalid_signature`
The `X-Mandate-Pop` ES256 signature failed cryptographic verification against the leaf mandate's `cnf.jwk` public key.
**Fix:** Sign `X-Mandate-Pop` with the private key matching the verified leaf `cnf.jwk` without modifying the JWS bytes.

### `pop_chain_mismatch`
The PoP payload's `chain_digest` does not equal the verified `mandate-proof@1` bundle's `chainDigest`.
**Fix:** Sign the HTTP PoP against the exact proof bundle attached in `X-Mandate-Proof`.

### `pop_request_mismatch`
The PoP payload's signed `method`, `origin`, `path`, or `query` does not match the incoming HTTP request (or `expectedRequestOrigin`).
**Fix:** Issue a fresh PoP JWS bound to the exact HTTP method, origin, pathname, and query string of the target request.

### `pop_body_mismatch`
The PoP payload's `body_sha256` does not equal `base64url(SHA-256(body))`, or a non-empty request body was sent without a signed `body_sha256` (or `requireBodyHash` was enabled).
**Fix:** Hash the exact request body bytes with `signHttpRequest()` and do not alter the body in transit.

### `pop_expired`
The PoP `iat` timestamp is older than `maxPopAgeSeconds` (default 60 s) or further ahead of verifier time than `maxClockSkewSeconds` (default 30 s).
**Fix:** Mint a fresh `X-Mandate-Pop` immediately before sending the HTTP request and ensure client/verifier clocks are synchronized.

### `pop_replayed`
The PoP `jti` nonce was already consumed by the configured `ReplayStore` within its freshness window, or the store refused to record it. `createMemoryReplayStore` refuses every new `jti` while it holds `maxEntries` unexpired ones.
**Fix:** Generate a unique `jti` for every HTTP request; never reuse a previously sent `X-Mandate-Pop` header. If fresh requests are refused under load, raise `maxEntries` or plug in a shared store.

### `invalid_http_request`
The incoming HTTP request's method or URL could not be parsed as a valid `http:` or `https:` request without embedded URL credentials.
**Fix:** Supply a valid HTTP method and absolute `http://` or `https://` request URL.

## Stamp Verification Refusal Codes

### `jwks_unavailable`
The issuer JWKS document was missing, `null`, or could not be fetched.
**Fix:** Ensure `/.well-known/jwks.json` is reachable and returns a valid JWK set.

### `malformed`
The stamp carries an undeclared key, or its attestation is not a well-formed compact ES256 JWS with a `kid` header and `typ: "mandate-use+jws"`, or the signed payload carries a claim other than `use_id`, `mandate_id`, `root_id`, `scope`, `chain_digest`, `iat`, `iss`, and `org_id`.
**Fix:** Verify the stamp JSON and attestation field were not corrupted. If you run the issuer, sign attestations with that `typ` and only those claims.

### `unknown_key`
No EC P-256 ES256 key in the JWKS matches the attestation JWS `kid`.
**Fix:** Refresh the issuer JWKS cache or verify the issuer URL matches the authority that minted the stamp.

### `bad_signature`
The stamp attestation's ES256 signature failed verification under the matching JWKS key.
**Fix:** Reject the stamp; the attestation is forged or tampered.

### `stamp_mismatch`
The signed JWS payload's `use_id`, `mandate_id`, `root_id`, `scope`, `chain_digest`, `org_id`, or `iss` does not match the surrounding stamp fields or expected tenant/issuer.
**Fix:** Reject the stamp; the attestation belongs to a different use, scope, issuer, or organization.

## Middleware Denial Codes

Returned by `@sibylline-labs/mandate-executor` and `@sibylline-labs/mandate-mcp` inside `MandateRequiredPayload` / `McpMandateRequiredPayload` in addition to the core authority, offline, and stamp codes above.

### `missing_mandate`
The tool call mapped to a governed Mandate scope, but no Mandate credential was present in `_meta.mandate`, `X-Mandate*` headers, or the configured tool input field.
**Fix:** Sign a Mandate covering the reported `scope` (for example by visiting `sign_url`) and retry the call with the proof or handle attached.

### `invalid_credential`
A Mandate credential was present in the request, but failed format, size, or policy validation (for example malformed JSON/base64url, an unrecognized handle shape, or an offline proof sent to an online-only gateway).
**Fix:** Supply a well-formed `mandate-proof@1` bundle or `mnd_` bearer handle allowed by the target middleware configuration.

### `scope_mapping_failed`
The configured `scopeMapper` threw an error or returned an empty/invalid scope (or a string containing a bearer token prefix).
**Fix:** Inspect the `scopeMapper` implementation for the called tool and ensure it returns either a canonical Mandate scope literal or `null`.

### `authority_error`
The middleware could not reach or validate a response from the configured Tier 2 online Mandate Authority, or received an online `mnd_` handle when no online authority was configured.
**Fix:** Verify the online Authority client `baseUrl`, credentials, and network reachability, or supply a Tier 1 offline proof if the gateway supports offline verification.

### `offline_use_capacity`
The verifier already holds `offline.maxLocalUseEntries` offline use counters (default 10,000) and none of them has expired, so it cannot track the `max_uses` of another mandate. It refuses the call instead of dropping a counter, because a dropped counter would let a spent mandate be used again. No use is charged and no `sign_url` is issued.
**Fix:** Retry after held mandates expire, issue mandates with a shorter `exp`, or raise `offline.maxLocalUseEntries`. Use a Tier 2 online Authority when many long-lived mandates are active at once.

## Payment Rail Adapter Error Codes

Returned by `@sibylline-labs/mandate-payments` (`createPaymentMandateGate`, `createCrossmintPaymentAdapter`, and `createAgentCardPaymentAdapter`) in addition to the core authority, offline, HTTP PoP, and stamp codes above.

### `cap_exceeded`
A requested payment draw would exceed the cumulative `max` spend ceiling of the root Mandate or one of its attenuated child hops. Every scope on a hop that describes the payment is a cap on it, so one small scope can refuse a payment that a larger one covers (or the upstream payment rail reported `ORDER_INTENT_AMOUNT_EXCEEDED`).
**Fix:** Stay within the remaining cumulative Mandate spend ceiling, or request a fresh human-signed Mandate with a higher `max` bound.

### `idempotency_conflict`
The supplied `Idempotency-Key` was already recorded in the reconcile store (`pending`, `issued`, `failed`, or `uncertain`) or rejected with HTTP 409 by the upstream rail.
**Fix:** Inspect the recorded reconcile status (`idempotencyStore.get(...)`) and upstream rail state before issuing a new draw with a fresh `Idempotency-Key`; never retry an uncertain or issued credential blindly.

### `credential_already_issued`
The upstream Crossmint rail returned `409 ORDER_INTENT_CREDENTIAL_ALREADY_ISSUED`, indicating a one-time card credential payload was already generated for that `Idempotency-Key` and cannot be replayed.
**Fix:** Do not retry credential minting; query `getOrderIntent()` to reconcile ledger spend and cancel the intent (`revokeOrderIntent`) if the original credential payload was lost.

### `rail_misconfigured`
The payment-rail adapter was invoked with missing credentials, a mismatched staging/production API key and environment, or an auth hook that failed or returned an empty token.
**Fix:** Supply matching staging or production rail credentials, configure a valid RS256 JWKS custom JWT provider or bearer token, and verify `baseUrl` uses `https://`.

### `rail_error`
The upstream payment rail returned an unexpected HTTP error, malformed response payload, or network transport failure.
**Fix:** Inspect the redacted error `detail`, `upstreamStatus`, and `upstreamCode`; for 5xx or transport errors after an idempotent write, reconcile upstream state before retrying.

### `intent_not_found`
The supplied Crossmint `orderIntentId` or `runId` failed identifier validation or was returned as HTTP 404 by the upstream rail.
**Fix:** Verify the `orderIntentId` or checkout `runId` exists in the configured Crossmint environment before minting, submitting payment, or revoking.

### `card_not_found`
The supplied AgentCard `cardId` failed identifier validation or was returned as HTTP 404 by the upstream rail.
**Fix:** Verify the virtual card ID exists and belongs to the configured AgentCard organization before reading details or closing the card.

### `line_unverified`
An online mandate has a hop above it whose caps the gate does not know, so it cannot tell whether the payment fits. No use was spent.
**Fix:** Pass `line` with the online credential: the `claims` of every node from the root to the presented mandate, root first, as the Authority returned them at mint. Without `line`, the Authority must serve `readLeaf`, and then only a root or a direct child of a root given to `registerRootCap` can pay.

## JIT Card Authorization Decline Codes

Returned by `createCardAuthorizer` and `verifyCardAuthorization` in `@sibylline-labs/mandate-payments`, alongside the offline verification codes (including `root_key_not_enrolled`) and `cap_exceeded`, `exhausted`, `expired`, `revoked`, and `not_covered` above. Each decision also carries the ISO 8583 DE39 response code to send to the card network, shown in brackets.

### `invalid_authorization_request`
The authorization was malformed: a missing or badly shaped field, a fractional or zero amount, or an authorization ID outside 1 to 255 safe characters (`30`). No receipt is signed.
**Fix:** Send either the normalized request or `{ mti, fields }` with DE3, 4, 7, 11, 18, 32, 42, and 49, and keep amounts in integer minor units.

### `unsupported_transaction`
The ISO 8583 message was not a purchase request: its MTI was not `0100`, `0101`, `0200`, or `0201`, or DE3 did not start with `00` (`57`). No receipt is signed.
**Fix:** Handle refunds, cash withdrawals, reversals, and advices outside the authorizer.

### `currency_not_allowed`
The purchase currency is outside the mandate's `currency` set, or is not one the package supports (`57`). An unsupported currency gets no signed receipt.
**Fix:** Request a mandate that names the currency, or decline the purchase.

### `merchant_not_allowed`
The mandate names a `merchant` and this purchase is at a different one, or its merchant ID could not be expressed as a mandate ref (`57`).
**Fix:** Compare the mandate's `merchant` with the request's `merchant` (`card:<DE32>/<DE42>` for ISO 8583 input).

### `mcc_not_allowed`
The merchant category code is outside the mandate's `mcc` set (`57`).
**Fix:** Request a mandate that includes the category, or decline the purchase.

### `hold_conflict`
The authorization ID already belongs to a different purchase, or to a hold that was released or has lapsed (`94`).
**Fix:** Reuse an ID only for a network retransmission of the same authorization.

### `hold_unavailable`
The `SpendHoldStore` threw, or did not answer within `holdTimeoutMs` (`91`). A hold that lands after the timeout is withdrawn through `SpendHoldStore.abort`, which gives back its money and its use. A store that threw may still have recorded the hold.
**Fix:** Check the store's health. After a throw, or with a store that has no `abort`, release the hold by authorization ID or let it lapse. On Cloudflare Workers set `waitUntil`, or the withdrawal may be cut off when the response is sent. `createLedgerSpendHoldStore` also throws on a request it cannot record, such as a `holdId` outside the idempotency-key character set.

## Attack Lab Error Codes

### `lab_runner_invalid`
The concurrency runner passed to `runLab({ concurrencyDst })` returned something other than a valid `dst-attestation@1` report for the requested seed range.
**Fix:** Return `schema`, `status`, `seedsRun` (1 to `count`), a `seedRange` equal to the input `seed` and `count`, and a complete `shrunkCounterexample` when one is present.

### `lab_scenario_failed`
A scenario could not show both sides: the check-then-record baseline did not overspend, the Mandate hold did not pass every seed, or Mandate refused a valid setup step.
**Fix:** With custom `--seed` or `--seeds` values, search more seeds. With the defaults, treat it as a regression in Mandate or in the injected runner.
