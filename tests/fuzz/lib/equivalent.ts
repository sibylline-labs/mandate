/**
 * Mutants that no input can tell from the original, grouped by the reason.
 *
 * An entry is a claim that a second check gives the same answer, so it needs an argument and not a guess.
 * If a change removes that second check, delete the entry and let the mutant run.
 */
const GROUPS: ReadonlyArray<readonly [reason: string, ids: ReadonlyArray<string>]> = [
  [
    "`Number.isNaN(undefined)` is false.",
    [
      "packages/core/src/cli/commands/exec.ts runExec check-off `now !== undefined`",
    ],
  ],
  [
    "The stricter test beside it is already false for any other type.",
    [
      "packages/core/src/core/claims/validate.ts isMaxDepth check-off `typeof v === \"number\"`",
      "packages/core/src/core/claims/validate.ts isMaxUses check-off `typeof v === \"number\"`",
      "packages/core/src/core/claims/validate.ts isNumericDate check-off `typeof v === \"number\"`",
      "packages/core/src/core/spend/ledger.ts isAmount check-off `typeof v === \"number\"`",
      "packages/core/src/core/spend/ledger.ts isPlan check-off `typeof plan !== \"object\"`",
      "packages/core/src/core/spend/ledger.ts reserve check-off `typeof key !== \"string\"`",
      "packages/payments/src/card-request.ts parseNormalized check-off `typeof amountCents !== \"number\"`",
      "packages/payments/src/card-request.ts parseNormalized check-off `typeof merchant !== \"string\"`",
    ],
  ],
  [
    "A JSON array or a primitive has none of the fields read next, so the following check refuses it with the same result.",
    [
      "packages/core/src/core/claims/validate.ts isRecord check-off `!Array.isArray(v)`",
      "packages/core/src/core/crypto/jwk.ts isRecord check-off `!Array.isArray(v)`",
      "packages/core/src/core/crypto/jwk.ts isRecord check-off `typeof v === \"object\"`",
      "packages/core/src/core/offline/attestation.ts isRecord check-off `!Array.isArray(v)`",
      "packages/core/src/core/offline/attestation.ts isRecord check-off `typeof v === \"object\"`",
      "packages/core/src/core/offline/verify.ts isRecord check-off `!Array.isArray(v)`",
      "packages/core/src/core/offline/verify.ts isRecord check-off `typeof v === \"object\"`",
      "packages/core/src/core/online/stamp.ts isRecord check-off `!Array.isArray(v)`",
      "packages/core/src/core/online/stamp.ts isRecord check-off `typeof v === \"object\"`",
      "packages/core/src/testing/memory-authority.ts isRecord check-off `!Array.isArray(v)`",
      "packages/executor/src/credential.ts isRecord check-off `!Array.isArray(v)`",
      "packages/mcp/src/extract.ts isRecord check-off `!Array.isArray(v)`",
      "packages/mcp/src/middleware.ts isRecord check-off `!Array.isArray(v)`",
      "packages/payments/src/card-request.ts isRecord check-off `!Array.isArray(v)`",
      "packages/payments/src/gate-online.ts isRecord check-off `!Array.isArray(v)`",
    ],
  ],
  [
    "Differs only for an all-zero limb, which both callers refuse first.",
    [
      "packages/core/src/core/crypto/der.ts encodeDerInteger boundary `start < limb.length - 1`",
    ],
  ],
  [
    "The limb length, minimality, and end-of-input checks around this one refuse the same bytes.",
    [
      "packages/core/src/core/crypto/der.ts parseDerSignature boundary `sig.length < 8`",
      "packages/core/src/core/crypto/der.ts parseDerSignature check-off `(seqLen & 0x80) !== 0`",
      "packages/core/src/core/crypto/der.ts parseDerSignature check-off `sig.length < 8`",
      "packages/core/src/core/crypto/der.ts readDerInteger boundary `offset + 2 > der.length`",
      "packages/core/src/core/crypto/der.ts readDerInteger boundary `raw.length > 1`",
      "packages/core/src/core/crypto/der.ts readDerInteger check-off `(len & 0x80) !== 0`",
      "packages/core/src/core/crypto/der.ts readDerInteger check-off `isAllZero(trimmed)`",
      "packages/core/src/core/crypto/der.ts readDerInteger check-off `len === 0`",
      "packages/core/src/core/crypto/der.ts readDerInteger check-off `offset + 2 > der.length`",
      "packages/core/src/core/crypto/der.ts readDerInteger check-off `raw.length > 1`",
      "packages/core/src/core/crypto/der.ts readDerInteger check-off `trimmed.length === 0`",
      "packages/core/src/core/crypto/der.ts readDerInteger guard-off `end > der.length`",
      "packages/core/src/core/crypto/der.ts readDerInteger guard-off `len === 0 || (len & 0x80) !== 0`",
    ],
  ],
  [
    "WebCrypto always returns a key pair for this algorithm.",
    [
      "packages/core/src/core/crypto/jwk.ts generateP256KeyPair check-off `!(\"privateKey\" in pair)`",
      "packages/core/src/core/crypto/jwk.ts generateP256KeyPair check-off `!(\"publicKey\" in pair)`",
      "packages/core/src/core/crypto/jwk.ts generateP256KeyPair guard-off `!(\"privateKey\" in pair) || !(\"publicKey\" in pair)`",
    ],
  ],
  [
    "Reading a member of `null` throws inside the `try`, which also returns `null`.",
    [
      "packages/core/src/core/crypto/jwk.ts importP256SignKey guard-off `jwk === null`",
      "packages/core/src/core/crypto/jwk.ts importP256VerifyKey guard-off `jwk === null`",
    ],
  ],
  [
    "43 characters of canonical base64url and 32 bytes imply each other.",
    [
      "packages/core/src/core/crypto/jwk.ts is32ByteB64Url check-off `bytes.length === 32`",
      "packages/core/src/core/crypto/jwk.ts is32ByteB64Url check-off `v.length !== 43`",
    ],
  ],
  [
    "An absent member reads as `undefined`, which the other operand tests.",
    [
      "packages/core/src/core/crypto/jwk.ts normalizeP256PublicJwk check-off `\"d\" in raw`",
    ],
  ],
  [
    "An empty or undecodable segment becomes text that is not a JSON object, which is refused with the same code.",
    [
      "packages/core/src/core/crypto/jws.ts parseCompactJws check-off `!headerSegment`",
      "packages/core/src/core/crypto/jws.ts parseCompactJws check-off `!payloadSegment`",
      "packages/core/src/core/crypto/jws.ts parseCompactJws check-off `headerBytes === null`",
      "packages/core/src/core/crypto/jws.ts parseCompactJws check-off `headerText === null`",
      "packages/core/src/core/crypto/jws.ts parseCompactJws check-off `payloadBytes === null`",
      "packages/core/src/core/crypto/jws.ts parseCompactJws check-off `payloadText === null`",
      "packages/core/src/core/crypto/jws.ts parseCompactJws check-off `raw.length === 0`",
      "packages/core/src/core/crypto/jws.ts parseCompactJws guard-off `headerText === null || payloadText === null`",
    ],
  ],
  [
    "Every supported runtime defines the class. The test guards hosts that do not.",
    [
      "packages/core/src/core/crypto/jws.ts verifyCompactEs256Jws check-off `typeof CryptoKey !== \"undefined\"`",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof check-off `typeof CryptoKey !== \"undefined\"`",
      "packages/mcp/src/extract.ts readHeader check-off `typeof Headers !== \"undefined\"`",
    ],
  ],
  [
    "WebCrypto refuses a P-256 signature of any other length with the same code.",
    [
      "packages/core/src/core/crypto/jws.ts verifyCompactEs256Jws guard-off `parsed.signature.length !== 64`",
      "packages/core/src/core/online/stamp.ts verifyMandateStamp guard-off `parsed.signature.length !== 64`",
    ],
  ],
  [
    "A `null` here fails the next parse or the signature check with the same code.",
    [
      "packages/core/src/core/crypto/webauthn.ts verifyWebAuthnAssertion guard-off `clientDataBytes === null`",
      "packages/core/src/core/crypto/webauthn.ts verifyWebAuthnAssertion guard-off `clientDataText === null`",
      "packages/core/src/core/crypto/webauthn.ts verifyWebAuthnAssertion guard-off `sigP1363 === null`",
    ],
  ],
  [
    "The decoded bytes are encoded again and compared with the input, which refuses the same text.",
    [
      "packages/core/src/core/encoding/base64url.ts base64UrlDecode check-off `!BASE64URL_RE.test(text)`",
      "packages/core/src/core/encoding/base64url.ts base64UrlDecode check-off `text.length % 4 === 1`",
      "packages/core/src/core/encoding/base64url.ts base64UrlDecode guard-off `!BASE64URL_RE.test(text) || text.length % 4 === 1`",
      "packages/core/src/core/encoding/base64url.ts base64UrlDecode guard-off `text.length === 0`",
    ],
  ],
  [
    "`Number.isSafeInteger(undefined)` is false.",
    [
      "packages/core/src/core/http/replay.ts createMemoryReplayStore check-off `options.maxEntries !== undefined`",
    ],
  ],
  [
    "The proof was already checked against the same clock, which refuses one that is not finite.",
    [
      "packages/core/src/core/http/verify.ts verifyHttpRequest check-off `!Number.isFinite(now)`",
    ],
  ],
  [
    "No canonical scope can contain a bearer prefix, so the next operand refuses it.",
    [
      "packages/core/src/core/http/verify.ts verifyHttpRequest check-off `holdsMandateBearer(mapped)`",
    ],
  ],
  [
    "The JWS parser gets the same limit, and its refusal maps to the same code.",
    [
      "packages/core/src/core/http/verify.ts verifyHttpRequest guard-off `rawPop.length > maxPopBytes`",
    ],
  ],
  [
    "The new proof is verified before it is returned, and that check refuses the same terms with the same code.",
    [
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof boundary `maxDepth >= leaf.max_depth`",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof boundary `now >= exp`",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof check-off `!isMaxDepth(maxDepth)`",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof check-off `!isMaxUses(maxUses)`",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof check-off `!isNumericDate(exp)`",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof check-off `!isNumericDate(iat)`",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof check-off `!narrowsAll(leaf.scopes, terms.scopes, narrowsCtx)`",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof check-off `exp > leaf.exp`",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof check-off `iat > exp`",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof check-off `maxDepth >= leaf.max_depth`",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof check-off `maxUses > leaf.max_uses`",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof guard-off `!isNumericDate(iat) || !isNumericDate(exp) || iat > exp`",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof guard-off `maxDepth >= leaf.max_depth || exp > leaf.exp || maxUses > leaf.max_uses || !narrowsAll(leaf.scopes, `",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof guard-off `now >= exp`",
      "packages/core/src/core/offline/attenuate.ts attenuateOfflineProof guard-off `terms.principal !== undefined && !isMandatePrincipal(terms.principal)`",
    ],
  ],
  [
    "No link may outlive its root, so the check on the leaf fires at the same time or earlier.",
    [
      "packages/core/src/core/offline/verify.ts verifyOfflineProof boundary `now >= root.request.exp`",
      "packages/core/src/core/offline/verify.ts verifyOfflineProof check-off `now >= root.request.exp`",
    ],
  ],
  [
    "The next operand is false for anything that is not an object.",
    [
      "packages/core/src/core/offline/verify.ts verifyOfflineProof check-off `isRecord(rootJwk)`",
    ],
  ],
  [
    "The value is not a usable key set or key, and the next step gives the same refusal.",
    [
      "packages/core/src/core/online/stamp.ts findKeyInJwks check-off `!isRecord(jwks)`",
      "packages/core/src/core/online/stamp.ts verifyMandateStamp guard-off `jwk === null`",
    ],
  ],
  [
    "Keys are unique, so the comparator never sees equal ones.",
    [
      "packages/core/src/core/scope/grammar.ts parseScope boundary `a < b`",
      "packages/core/src/core/scope/grammar.ts parseScope boundary `a > b`",
      "packages/core/src/core/scope/grammar.ts sorted boundary `a < b`",
      "packages/core/src/core/scope/grammar.ts sorted boundary `a > b`",
    ],
  ],
  [
    "An empty segment fails the character check that follows.",
    [
      "packages/core/src/core/scope/grammar.ts parseScope guard-off `query.length === 0`",
      "packages/core/src/core/scope/ref.ts parseRef check-off `raw.length === 0`",
      "packages/core/src/core/scope/ref.ts safeSegments check-off `part.length === 0`",
      "packages/core/src/core/scope/ref.ts safeSegments check-off `raw.endsWith(\"/\")`",
      "packages/core/src/core/scope/ref.ts safeSegments check-off `raw.length === 0`",
      "packages/core/src/core/scope/ref.ts safeSegments check-off `raw.startsWith(\"/\")`",
      "packages/core/src/core/scope/ref.ts safeSegments guard-off `raw.length === 0 || raw.startsWith(\"/\") || raw.endsWith(\"/\")`",
    ],
  ],
  [
    "The operands overlap: a value that fails this one also fails to parse or fails another.",
    [
      "packages/core/src/core/scope/grammar.ts same check-off `k === sorted[i]![0]`",
      "packages/core/src/core/scope/grammar.ts same check-off `reparsed !== null`",
      "packages/core/src/core/scope/grammar.ts same check-off `reparsed.action === parts.action`",
      "packages/core/src/core/scope/grammar.ts same check-off `reparsed.domain === parts.domain`",
      "packages/core/src/core/scope/grammar.ts same check-off `reparsed.params.every(([k, v], i) => k === sorted[i]![0] && v === sorted[i]![1])`",
      "packages/core/src/core/scope/grammar.ts same check-off `reparsed.params.length === sorted.length`",
      "packages/core/src/core/scope/grammar.ts same check-off `reparsed.scheme === scheme`",
      "packages/core/src/core/scope/grammar.ts same check-off `v === sorted[i]![1]`",
    ],
  ],
  [
    "Differs only for two identical literals, where either choice is the same string.",
    [
      "packages/core/src/core/scope/narrows.ts coveringScope boundary `parent.literal < best`",
      "packages/core/src/core/spend/plan.ts spendCapsOf boundary `a.scope < b.scope`",
      "packages/core/src/core/spend/plan.ts spendCapsOf boundary `scope < best.scope`",
    ],
  ],
  [
    "The operand only decides cases that the comparison after it refuses as well.",
    [
      "packages/core/src/core/scope/narrows.ts covers check-off `childRef === undefined`",
      "packages/core/src/core/scope/narrows.ts decodeRegisteredScope check-off `parts === null`",
      "packages/core/src/core/scope/narrows.ts decodeRegisteredScope check-off `version === null`",
      "packages/core/src/core/scope/narrows.ts valueOk check-off `Number.isSafeInteger(n)`",
      "packages/core/src/core/scope/ref.ts refContains check-off `c.segments !== undefined`",
      "packages/core/src/core/scope/ref.ts refContains check-off `p.segments !== undefined`",
      "packages/core/src/core/scope/ref.ts segmentPrefixContains boundary `parent.length > child.length`",
      "packages/core/src/core/scope/ref.ts segmentPrefixContains guard-off `parent.length > child.length`",
    ],
  ],
  [
    "Every hold is written with its buckets in one transaction.",
    [
      "packages/core/src/core/spend/ledger.ts bucketOf guard-off `bucket === undefined`",
    ],
  ],
  [
    "Only a captured hold has a captured amount above zero.",
    [
      "packages/core/src/core/spend/ledger.ts capture check-off `hold.status === \"captured\"`",
    ],
  ],
  [
    "A scope that does not decode has no `max` or version, which the next operand refuses.",
    [
      "packages/core/src/core/spend/plan.ts spendCapOf check-off `cap === null`",
    ],
  ],
  [
    "Calling a missing hook throws inside the `try` that ignores hook failures.",
    [
      "packages/core/src/testing/memory-authority.ts emit guard-off `options.onEvent === undefined`",
    ],
  ],
  [
    "A child can never be covered by, or go below, a parent for which this operand would matter.",
    [
      "packages/core/src/testing/memory-authority.ts hasInvalidScopeOrDirectRootViolation check-off `isChild`",
      "packages/core/src/testing/memory-authority.ts mintChild check-off `hasInvalidScopeOrDirectRootViolation(child.scopes, child.max_depth, true)`",
      "packages/core/src/testing/memory-authority.ts mintChild check-off `p.max_depth === 0`",
    ],
  ],
  [
    "A missing or malformed assertion fails verification with the same code.",
    [
      "packages/core/src/testing/memory-authority.ts mintRoot check-off `!c.isWebAuthnAssertion(input.assertion)`",
      "packages/core/src/testing/memory-authority.ts mintRoot check-off `input.assertion === null`",
    ],
  ],
  [
    "The value then matches no challenge, key, or stored hash, and is refused with the same code.",
    [
      "packages/core/src/testing/memory-authority.ts parseClientDataChallenge choose-first `isRecord(parsed)`",
      "packages/core/src/testing/memory-authority.ts parseClientDataChallenge choose-second `bytes === null`",
      "packages/core/src/testing/memory-authority.ts parseClientDataChallenge guard-off `text === null`",
      "packages/core/src/testing/memory-authority.ts present check-off `presented.claimedOrgId === orgUlid`",
      "packages/core/src/testing/memory-authority.ts verifyPasskey guard-off `jwk === undefined`",
      "packages/core/src/testing/memory-requests.ts claimRequest check-off `tokenHash === null`",
    ],
  ],
  [
    "An empty string holds no secret, and redacting it does nothing.",
    [
      "packages/executor/src/credential.ts collectSecrets boundary `trimmed.length > 0`",
      "packages/executor/src/credential.ts collectSecrets check-off `trimmed.length > 0`",
      "packages/mcp/src/extract.ts collectSecrets boundary `trimmed.length > 0`",
      "packages/mcp/src/extract.ts collectSecrets check-off `trimmed.length > 0`",
    ],
  ],
  [
    "No accepted input reaches this value, or the next check returns `null` for it as well.",
    [
      "packages/executor/src/credential.ts parseMandateCredential boundary `depth > 2`",
      "packages/executor/src/credential.ts parseMandateCredential check-off `\"proof\" in raw`",
      "packages/executor/src/credential.ts parseMandateCredential check-off `depth > 2`",
      "packages/executor/src/credential.ts parseMandateCredential check-off `raw === null`",
      "packages/executor/src/credential.ts parseMandateCredential check-off `raw === undefined`",
      "packages/executor/src/credential.ts parseMandateCredential check-off `trimmed.length === 0`",
      "packages/executor/src/credential.ts parseMandateCredential choose-second `parsed === undefined`",
      "packages/executor/src/credential.ts parseMandateCredential choose-second `parsed === undefined` #2",
      "packages/executor/src/credential.ts parseMandateCredential guard-off `bytes === null`",
      "packages/executor/src/credential.ts parseMandateCredential guard-off `depth > 2 || raw === undefined || raw === null`",
      "packages/mcp/src/extract.ts parseMcpCredential boundary `depth > 2`",
      "packages/mcp/src/extract.ts parseMcpCredential check-off `\"proof\" in raw`",
      "packages/mcp/src/extract.ts parseMcpCredential check-off `depth > 2`",
      "packages/mcp/src/extract.ts parseMcpCredential check-off `raw === null`",
      "packages/mcp/src/extract.ts parseMcpCredential check-off `raw === undefined`",
      "packages/mcp/src/extract.ts parseMcpCredential check-off `trimmed.length === 0`",
      "packages/mcp/src/extract.ts parseMcpCredential choose-second `parsed === undefined`",
      "packages/mcp/src/extract.ts parseMcpCredential choose-second `parsed === undefined` #2",
      "packages/mcp/src/extract.ts parseMcpCredential guard-off `decodedBytes === null`",
      "packages/mcp/src/extract.ts parseMcpCredential guard-off `depth > 2 || raw === undefined || raw === null`",
    ],
  ],
  [
    "Pruning again removes nothing. The test only saves time.",
    [
      "packages/executor/src/offline-uses.ts pruneExpired boundary `now <= prunedThrough`",
      "packages/executor/src/offline-uses.ts pruneExpired guard-off `now <= prunedThrough`",
      "packages/mcp/src/offline-uses.ts pruneExpired boundary `now <= prunedThrough`",
      "packages/mcp/src/offline-uses.ts pruneExpired guard-off `now <= prunedThrough`",
    ],
  ],
  [
    "A verified stamp has no refusal reason, and an unknown key implies a key source.",
    [
      "packages/executor/src/verifier.ts checkStamp check-off `!check.verified`",
      "packages/executor/src/verifier.ts checkStamp check-off `authority.jwks !== undefined` #2",
      "packages/mcp/src/verify.ts verifyOnlineStamp check-off `!check.verified`",
      "packages/mcp/src/verify.ts verifyOnlineStamp check-off `authority.jwks !== undefined` #2",
      "packages/payments/src/gate-online.ts checkOnlineStamp check-off `!res.verified`",
      "packages/payments/src/gate-online.ts checkOnlineStamp check-off `authority.jwks !== undefined` #2",
    ],
  ],
  [
    "Callers pass `tamper` for exactly the codes and scopes this operand excludes.",
    [
      "packages/executor/src/verifier.ts deny check-off `!tamper`",
      "packages/executor/src/verifier.ts deny check-off `SIGN_URL_ELIGIBLE.has(code)`",
      "packages/executor/src/verifier.ts deny check-off `scope !== null`",
      "packages/mcp/src/verify.ts resolveSignPrompt check-off `!SIGN_URL_ELIGIBLE.has(code)`",
      "packages/mcp/src/verify.ts resolveSignPrompt check-off `scope === null`",
      "packages/mcp/src/verify.ts resolveSignPrompt guard-off `scope === null || !SIGN_URL_ELIGIBLE.has(code)`",
    ],
  ],
  [
    "Calling a missing method throws inside the `try` that falls back to `signUrl`.",
    [
      "packages/executor/src/verifier.ts requestMandate check-off `authority?.createRequest !== undefined`",
      "packages/mcp/src/verify.ts resolveSignPrompt check-off `authority?.createRequest !== undefined`",
    ],
  ],
  [
    "Describing `null` also gives `null`.",
    [
      "packages/executor/src/verifier.ts safeDescribeScope guard-off `scope === null`",
      "packages/mcp/src/verify.ts safeDescribeScope guard-off `scope === null`",
    ],
  ],
  [
    "A primitive has no `_tag`, so it is refused as malformed either way.",
    [
      "packages/executor/src/verifier.ts verify check-off `typeof spendResult !== \"object\"`",
      "packages/executor/src/verifier.ts verify check-off `typeof spendResult === \"object\"`",
      "packages/mcp/src/verify.ts verifyCall check-off `typeof spendResult !== \"object\"`",
      "packages/mcp/src/verify.ts verifyCall check-off `typeof spendResult === \"object\"`",
    ],
  ],
  [
    "Calling a method of `null` throws inside the `try` that reports the same code.",
    [
      "packages/executor/src/verifier.ts verify guard-off `authority === null`",
      "packages/mcp/src/verify.ts verifyCall guard-off `authority === null`",
    ],
  ],
  [
    "An absent, blank, or malformed member is treated the same by the next operand or the caller.",
    [
      "packages/mcp/src/extract.ts extractMcpMandateCredential check-off `\"_mandate\" in params.arguments`",
      "packages/mcp/src/extract.ts extractMcpMandateCredential check-off `\"mandate\" in context.meta`",
      "packages/mcp/src/extract.ts extractMcpMandateCredential check-off `\"mandate\" in params._meta`",
      "packages/mcp/src/extract.ts extractMcpMandateCredential check-off `isRecord(params)`",
      "packages/mcp/src/extract.ts extractMcpMandateCredential check-off `isRecord(params)` #2",
      "packages/mcp/src/extract.ts extractSessionHint boundary `context.sessionId.trim().length > 0`",
      "packages/mcp/src/extract.ts extractSessionHint check-off `context.sessionId.trim().length > 0`",
      "packages/mcp/src/extract.ts extractSessionHint check-off `isRecord(params)`",
    ],
  ],
  [
    "The same parse has just succeeded inside `verify`.",
    [
      "packages/mcp/src/middleware.ts handleToolCall guard-off `!parsed.ok`",
    ],
  ],
  [
    "A batch with no tool call passes through the loop unchanged and is forwarded byte for byte.",
    [
      "packages/mcp/src/middleware.ts wrapFetchHandler check-off `item.method === \"tools/call\"`",
      "packages/mcp/src/middleware.ts wrapFetchHandler check-off `parsed.some((item) => isJsonRpcRequest(item) && item.method === \"tools/call\")`",
    ],
  ],
  [
    "The missing field becomes a value the normalized parser refuses with the same code.",
    [
      "packages/payments/src/card-request.ts parseIso8583 check-off `amount === null`",
      "packages/payments/src/card-request.ts parseIso8583 check-off `currency === null`",
      "packages/payments/src/card-request.ts parseIso8583 check-off `mcc === null`",
    ],
  ],
  [
    "The verified leaf covers the purchase and every link narrows, so no hop above can fail to.",
    [
      "packages/payments/src/card-verify.ts verifyCardAuthorization guard-off `caps === null`",
      "packages/payments/src/gate-hops.ts pushHop guard-off `caps === null`",
      "packages/payments/src/gate-verify.ts buildOfflineVerifiedResult guard-off `hops === null`",
    ],
  ],
  [
    "Differs only for two equal caps on one bucket.",
    [
      "packages/payments/src/gate-online.ts budgetsOf boundary `budget.capCents < prior.capCents`",
    ],
  ],
  [
    "No record is stored under a `null` key.",
    [
      "packages/payments/src/gate-online.ts precheck check-off `scopedIdempotencyKey !== null`",
    ],
  ],
  [
    "Counting a use on no hops always succeeds.",
    [
      "packages/payments/src/gate.ts commitSynchronousGuards boundary `offlineUseChecks.length > 0`",
      "packages/payments/src/gate.ts commitSynchronousGuards check-off `offlineUseChecks.length > 0`",
    ],
  ],
  [
    "`reserve` has already refused a full counter, and `abort` only returns a use that was counted.",
    [
      "packages/payments/src/hold-store.ts count check-off `settled < 0`",
      "packages/payments/src/hold-store.ts count check-off `settled > max`",
    ],
  ],
  [
    "A list of strings never includes `undefined`.",
    [
      "packages/payments/src/card-verify.ts allows check-off `value !== undefined`",
    ],
  ],
  [
    "Verifying the proof has already refused a scope or a root key that does not decode.",
    [
      "packages/payments/src/card-verify.ts explainUncovered check-off `decoded === null`",
      "packages/payments/src/card-verify.ts verifyCardAuthorization check-off `rootKey === null`",
    ],
  ],
  [
    "The next check refuses `null` with the same code.",
    [
      "packages/core/src/core/http/verify.ts verifyHttpRequest guard-off `proofInput.value === null`",
      "packages/core/src/core/spend/plan.ts planSpend check-off `amount === null`",
    ],
  ],
  [
    "A signed request always has the node that signing created.",
    [
      "packages/core/src/testing/memory-requests.ts claimRequest guard-off `node === undefined`",
    ],
  ],
];

/** Reason by mutant ID. */
export const EQUIVALENT: Readonly<Record<string, string>> = Object.fromEntries(GROUPS.flatMap(([reason, ids]) => ids.map((id) => [id, reason])));
