/**
 * Tier 2 online `MandateStamp` verifier against an issuer's JWKS (`/.well-known/jwks.json`).
 *
 * Pure WebCrypto, zero dependencies, fail-closed on untrusted `unknown` inputs.
 */

import { closedKeys, hasOnlyKeys } from "../claims/closed.js";
import { isMandateStamp, type MandateStamp, type MandateUseAttestationPayload } from "../claims/index.js";
import {
  importP256VerifyKey,
  normalizeP256PublicJwk,
  parseCompactJws,
  type P256PublicJwk,
} from "../crypto/index.js";
import { utf8Encode } from "../encoding/index.js";
import { MANDATE_STAMP_REFUSAL_TEXT, MANDATE_STAMP_REFUSALS, type MandateStampRefusal } from "../errors/index.js";

export { MANDATE_STAMP_REFUSAL_TEXT, MANDATE_STAMP_REFUSALS, type MandateStampRefusal };

export type MandateStampCheck =
  | { readonly verified: true; readonly kid: string; readonly iss?: string; readonly org_id?: string }
  | { readonly verified: false; readonly reason: MandateStampRefusal };

export interface VerifyMandateStampOptions {
  /** Expected `org_id` claim; verified when present in payload (or always when `requireOrgId` is true). */
  readonly expectedOrgId?: string;
  /** Require `org_id` to be present in the signed payload and equal to `expectedOrgId`. */
  readonly requireOrgId?: boolean;
  /** Expected `iss` claim; verified when present in payload (or always when `requireIssuer` is true). */
  readonly expectedIssuer?: string;
  /** Require `iss` to be present in the signed payload and equal to `expectedIssuer`. */
  readonly requireIssuer?: boolean;
}

const MANDATE_USE_JWS_TYP = "mandate-use+jws";

/** Every claim an issuer may sign. Verifiers must declare a new claim before any issuer adds it. */
const ATTESTATION_KEYS = closedKeys<MandateUseAttestationPayload>({
  use_id: true,
  mandate_id: true,
  root_id: true,
  scope: true,
  chain_digest: true,
  iat: true,
  iss: true,
  org_id: true,
});

const refused = (reason: MandateStampRefusal): MandateStampCheck => ({ verified: false, reason });

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

function findKeyInJwks(jwks: unknown, kid: string): P256PublicJwk | null {
  if (!isRecord(jwks) || !Array.isArray(jwks.keys)) return null;
  for (const entry of jwks.keys) {
    if (!isRecord(entry) || entry.kid !== kid) continue;
    return normalizeP256PublicJwk(entry);
  }
  return null;
}

/**
 * Verify that `stamp.attestation` is a genuine ES256 JWS signed by a key in `jwks`
 * and committing to the stamp's own `use_id`, `mandate_id` (`stamp.id`), `root_id`,
 * `scope`, `chain_digest`, and optional `org_id` / `iss` binding claims. A token of another `typ`,
 * or one with a claim `MandateUseAttestationPayload` does not declare, is `malformed`.
 */
export async function verifyMandateStamp(
  stamp: MandateStamp | unknown,
  jwks: unknown,
  optionsOrOrgId?: VerifyMandateStampOptions | string,
): Promise<MandateStampCheck> {
  if (jwks === undefined || jwks === null) return refused("jwks_unavailable");
  if (!isMandateStamp(stamp)) return refused("malformed");

  const options: VerifyMandateStampOptions =
    typeof optionsOrOrgId === "string" ? { expectedOrgId: optionsOrOrgId } : (optionsOrOrgId ?? {});

  const parsed = parseCompactJws(stamp.attestation, 4096);
  if (parsed === null || parsed.header.alg !== "ES256" || typeof parsed.header.kid !== "string" || parsed.header.kid.length === 0) {
    return refused("malformed");
  }
  if (parsed.header.typ !== MANDATE_USE_JWS_TYP) return refused("malformed");
  if (parsed.signature.length !== 64) return refused("bad_signature");

  const jwk = findKeyInJwks(jwks, parsed.header.kid);
  if (jwk === null) return refused("unknown_key");

  const key = await importP256VerifyKey(jwk);
  if (key === null) return refused("unknown_key");

  let sound: boolean;
  try {
    sound = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      parsed.signature,
      utf8Encode(`${parsed.headerSegment}.${parsed.payloadSegment}`),
    );
  } catch {
    return refused("bad_signature");
  }
  if (!sound) return refused("bad_signature");

  const payload = parsed.payload;
  if (!hasOnlyKeys(payload, ATTESTATION_KEYS)) return refused("malformed");
  const orgOk =
    options.expectedOrgId === undefined
      ? true
      : payload.org_id === undefined
        ? options.requireOrgId !== true
        : payload.org_id === options.expectedOrgId;
  const issOk =
    options.expectedIssuer === undefined
      ? true
      : payload.iss === undefined
        ? options.requireIssuer !== true
        : payload.iss === options.expectedIssuer;

  const matches =
    payload.use_id === stamp.use_id &&
    payload.mandate_id === stamp.id &&
    payload.root_id === stamp.root_id &&
    payload.scope === stamp.scope &&
    payload.chain_digest === stamp.chain_digest &&
    orgOk &&
    issOk;

  if (!matches) return refused("stamp_mismatch");
  return {
    verified: true,
    kid: parsed.header.kid,
    ...(typeof payload.iss === "string" ? { iss: payload.iss } : {}),
    ...(typeof payload.org_id === "string" ? { org_id: payload.org_id } : {}),
  };
}
