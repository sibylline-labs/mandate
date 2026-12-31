/** Project Wycheproof vectors, turned into verdict cases. */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { base64UrlDecode, base64UrlEncode, hexDecode, utf8Decode } from "../../../packages/core/dist/index.js";
import type { VerdictCase } from "../runtime/verdicts.mjs";

const PINNED = {
  "ecdsa_secp256r1_sha256_test.json": "182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332",
  "ecdsa_secp256r1_sha256_p1363_test.json": "c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986",
  "json_web_signature_test.json": "8e687a06fe8359f4ec51480f1a9f73c8faebd6f4c01b818b843b44eee54fd5d9",
  "json_web_key_test.json": "be983255bce26406f97020ec5458b33930a90d5f868e604fcd569c300aba2862",
} as const;

interface WycheproofTest {
  readonly tcId: number;
  readonly comment: string;
  readonly result: "valid" | "invalid" | "acceptable";
  readonly msg: string;
  readonly sig: string;
  readonly jws: string | Record<string, unknown>;
}

interface WycheproofFile {
  readonly numberOfTests: number;
  readonly testGroups: ReadonlyArray<{
    readonly publicKey: { readonly uncompressed: string };
    readonly public?: Record<string, unknown>;
    readonly private?: Record<string, unknown>;
    readonly tests: ReadonlyArray<WycheproofTest>;
  }>;
}

function load(name: keyof typeof PINNED): WycheproofFile {
  const bytes = gunzipSync(readFileSync(join(import.meta.dir, "../wycheproof", `${name}.gz`)));
  const digest = createHash("sha256").update(bytes).digest("hex");
  if (digest !== PINNED[name]) throw new Error(`${name}: sha256 is ${digest}, expected ${PINNED[name]}`);
  const file = JSON.parse(bytes.toString("utf8")) as WycheproofFile;
  const total = file.testGroups.reduce((n, g) => n + g.tests.length, 0);
  if (total !== file.numberOfTests) throw new Error(`${name}: read ${total} tests, the file declares ${file.numberOfTests}`);
  return file;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function ecdsaCases(name: keyof typeof PINNED, raw: boolean): Array<VerdictCase> {
  return load(name).testGroups.flatMap((group) => {
    const point = hexDecode(group.publicKey.uncompressed)!;
    const jwk = { kty: "EC", crv: "P-256", x: base64UrlEncode(point.subarray(1, 33)), y: base64UrlEncode(point.subarray(33)) };
    return group.tests.map((t) => ({
      id: `wycheproof/${raw ? "p1363" : "der"}/${t.tcId} ${t.comment}`,
      kind: "ecdsa" as const,
      input: { jwk, msg: t.msg, sig: t.sig, raw },
      want: t.result === "valid" ? "ok" : "refused",
    }));
  });
}

/** Mandate payloads are JSON objects and its only algorithm is ES256, so a valid vector outside that is refused. */
function isMandateShaped(jws: string, key: unknown): boolean {
  if (!isRecord(key) || key.crv !== "P-256" || (key.alg !== undefined && key.alg !== "ES256")) return false;
  const bytes = base64UrlDecode(jws.split(".")[1] ?? "");
  const text = bytes === null ? null : utf8Decode(bytes);
  try {
    return text !== null && isRecord(JSON.parse(text));
  } catch {
    return false;
  }
}

function jwsCases(name: keyof typeof PINNED): Array<VerdictCase> {
  return load(name).testGroups.flatMap((group) => {
    const source = group.public ?? group.private;
    const keys = isRecord(source) && Array.isArray(source.keys) ? (source.keys as ReadonlyArray<unknown>) : [source];
    return group.tests.flatMap((t) =>
      keys.map((jwk, i) => {
        const jws = t.jws;
        const accept = t.result === "valid" && typeof jws === "string" && isMandateShaped(jws, jwk);
        return {
          id: `wycheproof/${name.startsWith("json_web_key") ? "jwk" : "jws"}/${t.tcId}.${i} ${t.comment}`,
          kind: "jws" as const,
          input: { jws, jwk },
          want: accept ? "ok" : "refused",
        };
      }),
    );
  });
}

export function wycheproofCases(): Array<VerdictCase> {
  return [
    ...ecdsaCases("ecdsa_secp256r1_sha256_test.json", false),
    ...ecdsaCases("ecdsa_secp256r1_sha256_p1363_test.json", true),
    ...jwsCases("json_web_signature_test.json"),
    ...jwsCases("json_web_key_test.json"),
  ];
}
