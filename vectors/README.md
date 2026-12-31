# Mandate v1 Golden Test Vectors

Language-agnostic JSON conformance vectors for verifying Mandate v1 implementations across languages and runtimes (Node.js, Bun, Cloudflare `workerd`, browsers, Go, Rust, Python).

All cryptographic keys in these fixtures are freshly generated throwaway P-256 test keys with no production value.

## Suites

| File | Coverage |
|---|---|
| `offline-v1.json` | Tier 1 `mandate-proof@1` positive roots/chains (`cnf.jwk`, ASN.1 DER WebAuthn, dual-scheme narrowing, `argv_sha256`) and negative rejections (tampered payload, `UP=0`, `UV=0`, wrong `rpIdHash`, wrong `clientData.type`, wrong `origin`, tampered signature, expired root/leaf, widened scope/`exp`/`max_uses`/`max_depth`, depth exceeded, broken `parent_digest`, `alg: "none"`, direct-root-only delegation, missing `cnf.jwk`, uncovered scope), plus enrolment: an unenrolled root and its child, no keys configured, an empty list, and the explicit opt-out. |
| `narrows-v1.json` | 6-type `narrows()` partial-order lattice (`int`, `timestamp`, `set`, `level`, `enum`, `ref`), ordering-independent `coveringScope`, non-merging across parent scopes, `role:tpm@N`, `sr:us:mandate:` alias, and grammar rejections (unsorted params, wildcards). |
| `stamp-v1.json` | Tier 2 `MandateStamp` JWKS ES256 verification and refusals (`jwks_unavailable`, `unknown_key`, `malformed`, `bad_signature`, `stamp_mismatch` on scope/`org_id`/`iss`). |
| `legacy-attestation-v1.json` | Compatibility `mandate-offline-proof@1` human + child agent attestation bundles and tamper rejections. |
| `http-pop.json` | HTTP Request Proof-of-Possession (`mandate-pop+jws`) positive root/attenuated GET/POST/body/custom-mapper requests and negative rejections (`missing_proof`, `missing_pop`, `pop_invalid_signature`, `invalid_pop`, `pop_chain_mismatch`, `pop_request_mismatch`, `pop_body_mismatch`, `pop_expired`, `pop_replayed`, `missing_cnf_jwk`, `user_verification_required`, `not_covered`, `root_key_not_enrolled`). |
| `strict-wire-v1.json` | 64-byte ASN.1 DER WebAuthn signatures (valid, malformed, raw P1363 refused and opted in), undeclared keys refused on proofs, links, PoPs, legacy bundles, stamps and signed stamp attestations, a wrong or missing attestation `typ`, `crit` headers, and replay-store capacity steps. |
| `card-jit-v1.json` | JIT card authorization decisions (approve, attenuated chain, ISO 8583 input, retransmission, over-cap, cumulative over-cap, wrong MCC/merchant/currency, expired, revoked root, unenrolled root key, tampered terms, reused ID) with DE39 codes and exact receipt sentences, plus signed-receipt verification. |

## Running the Conformance Matrix

```bash
bun run test:bun      # Bun runtime
bun run test:node     # Node.js >= 20 against packages/core/dist/
bun run test:workerd  # Cloudflare workerd (zero nodejs_compat) against packages/core/dist/
```

To regenerate all vectors cleanly:

```bash
bun run vectors:generate
bun tests/support/generate-strict-wire-vectors.ts   # strict-wire-v1.json, built on the two suites above
```
