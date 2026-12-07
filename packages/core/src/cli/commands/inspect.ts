/**
 * `mandate inspect <file>` — decode a proof or stamp and render every signed
 * scope in plain English (`describeMandateScope`) without printing secrets.
 */

import {
  describeMandateScope,
  MANDATE_OFFLINE_PROOF_VERSION,
  parseCompactJws,
  rootRequestDigest,
  type MandateOfflineProof,
} from "../../core/index.js";
import { boolFlag, parseCliArgs } from "../args.js";
import { printError, readJsonFile, type CliIo } from "../format.js";

const INSPECT_FLAGS = {
  json: { type: "boolean" },
} as const;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

export async function runInspect(argv: ReadonlyArray<string>, io: CliIo): Promise<number> {
  const args = parseCliArgs(argv, INSPECT_FLAGS);
  if (!args.ok) {
    io.stderr(`Usage error: ${args.message}`);
    return 2;
  }
  const { parsed } = args;
  const json = boolFlag(parsed, "json");
  const file = parsed.positionals[0];
  if (!file) {
    io.stderr("Usage: mandate inspect <proof-or-stamp.json> [--json]");
    return 2;
  }

  const loaded = readJsonFile(file);
  if (!loaded.ok) {
    printError(io, "invalid_format", loaded.error, json);
    return 2;
  }
  const doc = loaded.data;
  if (!isRecord(doc)) {
    printError(io, "invalid_format", "Document must be a JSON object", json);
    return 1;
  }

  if (doc.version === MANDATE_OFFLINE_PROOF_VERSION && isRecord(doc.root) && isRecord(doc.root.request) && Array.isArray(doc.links)) {
    const proof = doc as unknown as MandateOfflineProof;
    const req = proof.root.request;
    const rootDigest = await rootRequestDigest(req);
    const rootScopes = req.scopes.map((scope) => ({ scope, description: describeMandateScope(scope) ?? "(unregistered)" }));
    const links = proof.links.map((jws, idx) => {
      const parsedLink = parseCompactJws(jws);
      const scopes = Array.isArray(parsedLink?.payload.scopes)
        ? (parsedLink.payload.scopes as string[]).map((s) => ({ scope: s, description: describeMandateScope(s) ?? "(unregistered)" }))
        : [];
      return {
        hop: idx + 1,
        typ: parsedLink?.header.typ ?? null,
        exp: parsedLink?.payload.exp ?? null,
        max_depth: parsedLink?.payload.max_depth ?? null,
        max_uses: parsedLink?.payload.max_uses ?? null,
        scopes,
      };
    });

    const summary = {
      version: proof.version,
      root_digest: rootDigest,
      rp_id: proof.root.webauthn?.rpId ?? null,
      principal: req.principal,
      iat: req.iat,
      exp: req.exp,
      max_depth: req.max_depth,
      max_uses: req.max_uses,
      has_cnf_jwk: req.cnf !== undefined,
      scopes: rootScopes,
      links,
    };

    if (json) {
      io.stdout(JSON.stringify(summary, null, 2));
    } else {
      io.stdout(`Version:     ${summary.version}`);
      io.stdout(`Root digest: ${summary.root_digest}`);
      io.stdout(`Principal:   ${req.principal._tag}:${req.principal.member_id}`);
      io.stdout(`Limits:      exp=${req.exp} max_depth=${req.max_depth} max_uses=${req.max_uses}`);
      io.stdout(`Root scopes:`);
      for (const s of rootScopes) io.stdout(`  - ${s.scope}  (${s.description})`);
      if (links.length > 0) {
        io.stdout(`Delegation links (${links.length}):`);
        for (const l of links) {
          io.stdout(`  [${l.hop}] exp=${l.exp} max_depth=${l.max_depth} max_uses=${l.max_uses}`);
          for (const s of l.scopes) io.stdout(`      - ${s.scope}  (${s.description})`);
        }
      }
    }
    return 0;
  }

  if (typeof doc.attestation === "string" && typeof doc.scope === "string") {
    const description = describeMandateScope(doc.scope) ?? "(unregistered)";
    const summary = {
      kind: "mandate-stamp",
      id: doc.id ?? null,
      use_id: doc.use_id ?? null,
      root_id: doc.root_id ?? null,
      scope: doc.scope,
      description,
      chain_digest: doc.chain_digest ?? null,
    };
    if (json) {
      io.stdout(JSON.stringify(summary, null, 2));
    } else {
      io.stdout(`Kind:        mandate-stamp`);
      io.stdout(`Mandate ID:  ${summary.id}`);
      io.stdout(`Root ID:     ${summary.root_id}`);
      io.stdout(`Scope:       ${summary.scope}  (${summary.description})`);
    }
    return 0;
  }

  printError(io, "invalid_format", "Unsupported document format", json);
  return 1;
}
