import type { SqlReader, SqlTransaction } from "apps";
import {
  base64UrlDecode,
  utf8Decode,
  verifyOfflineProof,
  type P256PublicJwk,
  type RootKeyPolicy,
} from "@sibylline-labs/mandate";
import {
  DEFAULT_BUYER_ID,
  DEFAULT_RP_ID,
  defaultOriginForRpId,
  isLocalHostname,
  type MandateAuthorityAccount,
} from "./accounts.js";
import type { SqlRowBase } from "./dto.js";
import { briefRefContains, MANDATE_PAY_REGISTRY } from "./scopes.js";

export * from "./dto.js";

export interface RuntimeConfig {
  readonly rpId: string;
  readonly origin: string | null;
  readonly displayOrigin: string;
  readonly allowInsecureHttp: boolean;
  readonly authorityUrl: string | null;
  readonly activeBuyerId: string;
  readonly pinnedToAccount: boolean;
  readonly rootKeys: RootKeyPolicy;
  readonly updatedAt: number;
}

interface MandateConfigRow extends SqlRowBase {
  expected_rp_id: string;
  expected_origin: string | null;
  authority_url: string | null;
  active_buyer_id: string;
  updated_at: number;
}

/** The linked account's passkeys. A blank or unreadable field enrols nobody, so every offline Mandate is refused. */
function enrolledKeysOf(raw: string | undefined): RootKeyPolicy {
  let keys: unknown = [];
  try {
    if (raw?.trim()) keys = JSON.parse(raw);
  } catch {
    // Keep the empty list.
  }
  return { enrolledRootKeys: keys as ReadonlyArray<P256PublicJwk> };
}

export function resolveRuntimeConfig(
  sql: SqlReader,
  authorityAccounts: readonly MandateAuthorityAccount[],
): RuntimeConfig {
  const row = sql
    .exec<MandateConfigRow>(
      "SELECT expected_rp_id, expected_origin, authority_url, active_buyer_id, updated_at FROM mandate_config WHERE id = 1",
    )
    .toArray()[0];
  const acct = authorityAccounts[0];
  if (acct !== undefined) {
    const rpId = acct.fields.expectedRpId?.trim() || DEFAULT_RP_ID;
    const allowInsecureHttp = isLocalHostname(rpId);
    const origin = acct.fields.expectedOrigin?.trim() || (allowInsecureHttp ? null : `https://${rpId}`);
    return {
      rpId,
      origin,
      displayOrigin: origin ?? defaultOriginForRpId(rpId),
      allowInsecureHttp,
      authorityUrl: acct.fields.authorityUrl?.trim() || null,
      activeBuyerId: row?.active_buyer_id.trim() || DEFAULT_BUYER_ID,
      pinnedToAccount: true,
      rootKeys: enrolledKeysOf(acct.fields.enrolledRootKeys),
      updatedAt: row?.updated_at ?? 0,
    };
  }

  const rpId = row?.expected_rp_id.trim() || DEFAULT_RP_ID;
  const allowInsecureHttp = isLocalHostname(rpId);
  const origin = row?.expected_origin?.trim() || null;
  return {
    rpId,
    origin,
    displayOrigin: origin ?? defaultOriginForRpId(rpId),
    allowInsecureHttp,
    authorityUrl: row?.authority_url?.trim() || null,
    activeBuyerId: row?.active_buyer_id.trim() || DEFAULT_BUYER_ID,
    pinnedToAccount: false,
    // The unlinked demo has no enrolment step: each visitor signs with a passkey made in their own browser.
    rootKeys: { allowUnenrolledRoot: true },
    updatedAt: row?.updated_at ?? 0,
  };
}

export function setActiveBuyerInSql(tx: SqlTransaction, cfg: RuntimeConfig, buyerId: string): RuntimeConfig {
  const cleanBuyer = buyerId.trim() || DEFAULT_BUYER_ID;
  const now = Math.floor(Date.now() / 1000);
  tx.exec(
    `INSERT INTO mandate_config (id, expected_rp_id, expected_origin, authority_url, active_buyer_id, updated_at)
     VALUES (1, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       active_buyer_id = excluded.active_buyer_id,
       updated_at = excluded.updated_at`,
    cfg.rpId,
    cfg.origin,
    cfg.authorityUrl,
    cleanBuyer,
    now,
  );
  return { ...cfg, activeBuyerId: cleanBuyer, updatedAt: now };
}

function isAllowedOriginForRpId(hostname: string, rpId: string): boolean {
  return hostname === rpId || hostname.endsWith(`.${rpId}`);
}

export function validateProofOriginAndRpId(
  proof: unknown,
  cfg: RuntimeConfig,
):
  | { readonly ok: true; readonly rpId: string; readonly origin: string }
  | { readonly ok: false; readonly code: string; readonly detail: string } {
  if (typeof proof !== "object" || proof === null || Array.isArray(proof)) {
    return { ok: false, code: "invalid_structure", detail: "Proof must be a JSON object" };
  }
  const root = (proof as { root?: unknown }).root;
  if (typeof root !== "object" || root === null || Array.isArray(root)) {
    return { ok: false, code: "invalid_structure", detail: "Missing root object in Mandate proof" };
  }
  const wa = (root as { webauthn?: unknown }).webauthn;
  if (typeof wa !== "object" || wa === null || Array.isArray(wa)) {
    return { ok: false, code: "invalid_structure", detail: "Missing root.webauthn assertion" };
  }
  const waRec = wa as { rpId?: unknown; clientDataJSON?: unknown };
  const presentedRpId = typeof waRec.rpId === "string" ? waRec.rpId.trim().toLowerCase() : "";
  if (!presentedRpId) {
    return { ok: false, code: "rp_id_mismatch", detail: "WebAuthn proof is missing root.webauthn.rpId" };
  }
  if (typeof waRec.clientDataJSON !== "string" || waRec.clientDataJSON.length === 0) {
    return { ok: false, code: "invalid_client_data", detail: "Missing clientDataJSON in WebAuthn proof" };
  }
  const decodedBytes = base64UrlDecode(waRec.clientDataJSON);
  if (decodedBytes === null) {
    return { ok: false, code: "invalid_client_data", detail: "clientDataJSON is not valid base64url" };
  }
  const decodedText = utf8Decode(decodedBytes);
  if (decodedText === null) {
    return { ok: false, code: "invalid_client_data", detail: "clientDataJSON is not valid UTF-8" };
  }
  let clientData: { origin?: unknown };
  try {
    clientData = JSON.parse(decodedText) as { origin?: unknown };
  } catch {
    return { ok: false, code: "invalid_client_data", detail: "clientDataJSON is not valid JSON" };
  }
  if (typeof clientData.origin !== "string" || clientData.origin.length === 0) {
    return { ok: false, code: "invalid_client_data", detail: "clientDataJSON missing origin string" };
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(clientData.origin);
  } catch {
    return { ok: false, code: "invalid_client_data", detail: "clientDataJSON origin is not a valid URL" };
  }
  const originHost = parsedUrl.hostname.toLowerCase();

  if (cfg.pinnedToAccount) {
    const expectedRp = cfg.rpId.toLowerCase();
    if (presentedRpId !== expectedRp) {
      return { ok: false, code: "rp_id_mismatch", detail: `Expected rpId=${expectedRp}, got ${presentedRpId}` };
    }
    if (cfg.origin !== null && clientData.origin !== cfg.origin) {
      return { ok: false, code: "origin_mismatch", detail: `Expected origin=${cfg.origin}, got ${clientData.origin}` };
    }
    if (!isAllowedOriginForRpId(originHost, expectedRp)) {
      return { ok: false, code: "origin_mismatch", detail: `Origin host ${originHost} does not match ${expectedRp}` };
    }
    const validScheme = isLocalHostname(originHost)
      ? parsedUrl.protocol === "http:" || parsedUrl.protocol === "https:"
      : parsedUrl.protocol === "https:";
    if (!validScheme) {
      return { ok: false, code: "origin_mismatch", detail: `Origin protocol ${parsedUrl.protocol} not allowed` };
    }
    return { ok: true, rpId: expectedRp, origin: clientData.origin };
  }

  const localAllowed =
    isLocalHostname(presentedRpId) &&
    isLocalHostname(originHost) &&
    (parsedUrl.protocol === "http:" || parsedUrl.protocol === "https:") &&
    isAllowedOriginForRpId(originHost, presentedRpId);
  const cloudAllowed =
    presentedRpId.endsWith(".executor.website") &&
    originHost.endsWith(".executor.website") &&
    parsedUrl.protocol === "https:" &&
    isAllowedOriginForRpId(originHost, presentedRpId);

  if (!localAllowed && !cloudAllowed) {
    return {
      ok: false,
      code: "origin_mismatch",
      detail: `Origin ${clientData.origin} (rpId=${presentedRpId}) is not a localhost or *.executor.website context. Link Mandate Authority to pin a custom domain.`,
    };
  }
  return { ok: true, rpId: presentedRpId, origin: clientData.origin };
}

export async function verifyProofWithRuntimeConfig(
  proof: unknown,
  cfg: RuntimeConfig,
  requiredScope?: string,
) {
  const checked = validateProofOriginAndRpId(proof, cfg);
  if (!checked.ok) {
    return { ok: false as const, code: checked.code, detail: checked.detail };
  }
  return verifyOfflineProof(proof, {
    registry: MANDATE_PAY_REGISTRY,
    refContains: briefRefContains,
    expectedRpId: checked.rpId,
    expectedOrigin: checked.origin,
    ...(requiredScope ? { requiredScope } : {}),
    ...cfg.rootKeys,
  });
}
