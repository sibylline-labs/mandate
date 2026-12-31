/**
 * `mandate verify <file>` — verify Tier 1 offline proofs (`mandate-proof@1`),
 * legacy attestation bundles (`mandate-offline-proof@1`), or Tier 2 `MandateStamp`
 * documents against a JWKS file or URL.
 */

import {
  MANDATE_LEGACY_PROOF_VERSION,
  MANDATE_OFFLINE_PROOF_VERSION,
  MANDATE_STAMP_REFUSAL_TEXT,
  verifyAttestationBundle,
  verifyMandateStamp,
  verifyOfflineProof,
} from "../../core/index.js";
import { boolFlag, intFlag, parseCliArgs, strFlag } from "../args.js";
import { printError, readJsonFile, type CliIo } from "../format.js";
import { readRootKeyPolicy, ROOT_KEY_FLAGS, ROOT_KEY_USAGE } from "../root-keys.js";

const VERIFY_FLAGS = {
  scope: { type: "string" },
  "rp-id": { type: "string" },
  origin: { type: "string" },
  now: { type: "string" },
  jwks: { type: "string" },
  "org-id": { type: "string" },
  ...ROOT_KEY_FLAGS,
  issuer: { type: "string" },
  "allow-insecure-http": { type: "boolean" },
  json: { type: "boolean" },
} as const;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

async function loadJwks(source: string, allowInsecureHttp: boolean): Promise<{ ok: true; data: unknown } | { ok: false; error: string }> {
  if (source.startsWith("https://") || (allowInsecureHttp && source.startsWith("http://"))) {
    try {
      const res = await fetch(source, { headers: { accept: "application/json" } });
      if (!res.ok) return { ok: false, error: `JWKS HTTP ${res.status}` };
      return { ok: true, data: (await res.json()) as unknown };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.name : "NetworkError" };
    }
  }
  if (source.startsWith("http://")) {
    return { ok: false, error: "Refusing insecure http:// JWKS URL without --allow-insecure-http" };
  }
  return readJsonFile(source);
}

export async function runVerify(argv: ReadonlyArray<string>, io: CliIo): Promise<number> {
  const args = parseCliArgs(argv, VERIFY_FLAGS);
  if (!args.ok) {
    io.stderr(`Usage error: ${args.message}`);
    return 2;
  }
  const { parsed } = args;
  const json = boolFlag(parsed, "json");
  const file = parsed.positionals[0];
  if (!file) {
    io.stderr(`Usage: mandate verify <proof-or-stamp.json> ${ROOT_KEY_USAGE} [--scope <scope>] [--rp-id <rpId>] [--origin <origin>] [--now <epoch>] [--jwks <file|url>] [--json]`);
    return 2;
  }

  const now = intFlag(parsed, "now");
  if (now !== undefined && Number.isNaN(now)) {
    printError(io, "invalid_structure", "--now must be a non-negative integer epoch timestamp", json);
    return 2;
  }

  const loaded = readJsonFile(file);
  if (!loaded.ok) {
    printError(io, "invalid_format", loaded.error, json);
    return 2;
  }
  const doc = loaded.data;

  const rootKeys = readRootKeyPolicy(parsed);
  if (!rootKeys.ok) {
    printError(io, "invalid_public_key", rootKeys.error, json);
    return 2;
  }

  const jwksSource = strFlag(parsed, "jwks");
  const isStamp = jwksSource !== undefined || (isRecord(doc) && typeof doc.attestation === "string" && doc.version === undefined);
  const isLegacy = isRecord(doc) && doc.version === MANDATE_LEGACY_PROOF_VERSION;
  if ((isStamp || isLegacy) && rootKeys.policy.enrolledRootKeys !== undefined) {
    printError(io, "invalid_structure", `--enrolled-key applies only to ${MANDATE_OFFLINE_PROOF_VERSION} documents`, json);
    return 2;
  }

  if (isStamp) {
    const jwksLoaded =
      jwksSource === undefined ? { ok: true as const, data: null } : await loadJwks(jwksSource, boolFlag(parsed, "allow-insecure-http"));
    if (!jwksLoaded.ok) {
      printError(io, "jwks_unavailable", jwksLoaded.error, json);
      return 1;
    }
    const orgId = strFlag(parsed, "org-id");
    const issuer = strFlag(parsed, "issuer");
    const check = await verifyMandateStamp(doc, jwksLoaded.data, {
      ...(orgId !== undefined ? { expectedOrgId: orgId } : {}),
      ...(issuer !== undefined ? { expectedIssuer: issuer } : {}),
    });
    if (json) {
      io.stdout(JSON.stringify(check, null, 2));
    } else if (check.verified) {
      io.stdout(`PASS  stamp  — verified ES256 attestation (kid=${check.kid})`);
    } else {
      io.stderr(`FAIL  ${check.reason}  — ${MANDATE_STAMP_REFUSAL_TEXT[check.reason]}`);
    }
    return check.verified ? 0 : 1;
  }

  if (isLegacy) {
    const rpId = strFlag(parsed, "rp-id");
    const origin = strFlag(parsed, "origin");
    const res = await verifyAttestationBundle(doc, {
      ...(rpId !== undefined ? { expectedRpId: rpId } : {}),
      ...(origin !== undefined ? { expectedOrigin: origin } : {}),
    });
    if (json) {
      io.stdout(JSON.stringify(res, null, 2));
    } else {
      for (const c of res.checks) io.stdout(`${c.ok ? "PASS" : "FAIL"}  ${c.name}  — ${c.detail}`);
    }
    return res.ok ? 0 : 1;
  }

  const rpId = strFlag(parsed, "rp-id");
  const origin = strFlag(parsed, "origin");
  const scope = strFlag(parsed, "scope");
  const res = await verifyOfflineProof(doc, {
    ...(rpId !== undefined ? { expectedRpId: rpId } : {}),
    ...(origin !== undefined ? { expectedOrigin: origin } : {}),
    ...(now !== undefined ? { now } : {}),
    ...(scope !== undefined ? { requiredScope: scope } : {}),
    ...rootKeys.policy,
  });

  if (json) {
    io.stdout(JSON.stringify(res, null, 2));
  } else {
    for (const c of res.checks) io.stdout(`${c.ok ? "PASS" : "FAIL"}  ${c.name}  — ${c.detail}`);
    if (res.ok) {
      io.stdout(`VERIFIED (${MANDATE_OFFLINE_PROOF_VERSION}): depth=${res.depth} chain_digest=${res.chainDigest}`);
    } else {
      io.stderr(`FAIL  ${res.code}  — ${res.detail}`);
    }
  }
  return res.ok ? 0 : 1;
}
