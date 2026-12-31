/**
 * Evaluate one JSON-serializable case against the compiled packages and reduce the outcome to a string.
 * The same file runs in Bun, Node, and workerd, so the only variable between verdicts is the runtime.
 */

async function ecdsa(m, { jwk, msg, sig, raw }) {
  const key = await m.importP256VerifyKey(jwk);
  if (key === null) return "invalid_public_key";
  const bytes = m.hexDecode(sig);
  const p1363 = raw ? (bytes.length === 64 ? bytes : null) : m.derToP1363(bytes, { allowRawP1363: false });
  if (p1363 === null) return "bad_encoding";
  return (await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, p1363, m.hexDecode(msg))) ? "ok" : "invalid_signature";
}

const evaluators = {
  ecdsa,
  der: (m, _p, { sig, allowRaw }) => {
    const out = m.derToP1363(m.hexDecode(sig), { allowRawP1363: allowRaw });
    return out === null ? "bad_encoding" : `ok:${m.hexEncode(out)}`;
  },
  jwk: async (m, _p, { jwk }) => ((await m.importP256VerifyKey(jwk)) === null ? "invalid_public_key" : "ok"),
  jws: async (m, _p, { jws, jwk, typ }) => {
    const res = await m.verifyCompactEs256Jws(jws, jwk, typ === undefined ? {} : { expectedTyp: typ });
    return res.ok ? "ok" : res.code;
  },
  webauthn: async (m, _p, { assertion, jwk, options }) => {
    const res = await m.verifyWebAuthnAssertion(assertion, jwk, options);
    return res.ok ? `ok:${res.flags}:${res.signCount}` : res.code;
  },
  proof: async (m, p, { proof, options, registry }) => {
    const res = await m.verifyOfflineProof(proof, { ...options, ...(registry === "payments" ? { registry: p.PAYMENT_MANDATE_REGISTRY } : {}) });
    return res.ok ? `ok:${res.chainDigest}` : res.code;
  },
  http: async (m, _p, { request, options }) => {
    const res = await m.verifyHttpRequest(request, options);
    return res.ok ? `ok:${res.pop.jti}` : res.code;
  },
  stamp: async (m, _p, { stamp, jwks, options }) => {
    const res = await m.verifyMandateStamp(stamp, jwks, options);
    return res.verified ? "ok" : res.reason;
  },
  attestation: async (m, _p, { bundle, options }) => {
    const res = await m.verifyAttestationBundle(bundle, options);
    return res.ok ? "ok" : res.code;
  },
  receipt: async (_m, p, { jws, jwk }) => {
    const res = await p.verifyCardReceipt(jws, jwk);
    return res.ok ? "ok" : res.code;
  },
  card: async (_m, p, { input, options }) => {
    const { now, ...rest } = options;
    const res = await p.verifyCardAuthorization(input, { ...rest, now: () => now });
    return res.ok ? `ok:${res.chainDigest}` : res.code;
  },
};

export async function evaluate(mandate, payments, { kind, input }) {
  try {
    return kind === "ecdsa" ? await ecdsa(mandate, input) : await evaluators[kind](mandate, payments, input);
  } catch (error) {
    return `threw:${error instanceof Error ? error.name : typeof error}`;
  }
}

export async function evaluateAll(mandate, payments, cases) {
  const out = [];
  for (const item of cases) out.push(await evaluate(mandate, payments, item));
  return out;
}
