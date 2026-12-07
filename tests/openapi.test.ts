import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import {
  MANDATE_CLAIM_TOKEN_HEADER,
  MANDATE_CONTRACT_VERSION,
  MANDATE_REFUSAL_CODES,
  MANDATE_REQUEST_REFUSAL_CODES,
} from "@sibylline-labs/mandate";

type JsonObject = Record<string, unknown>;

function collectRefs(node: unknown, out: string[] = []): string[] {
  if (node === null || typeof node !== "object") return out;
  if (Array.isArray(node)) {
    for (const item of node) collectRefs(item, out);
    return out;
  }
  const obj = node as JsonObject;
  if (typeof obj.$ref === "string") out.push(obj.$ref);
  for (const value of Object.values(obj)) collectRefs(value, out);
  return out;
}

function resolvePointer(doc: JsonObject, ref: string): unknown {
  if (!ref.startsWith("#/")) return undefined;
  let cur: unknown = doc;
  for (const part of ref.slice(2).split("/")) {
    if (cur === null || typeof cur !== "object" || !(part in (cur as JsonObject))) return undefined;
    cur = (cur as JsonObject)[part];
  }
  return cur;
}

describe("docs/openapi/mandate-v1.yaml", () => {
  // admits: boundary-io: parses real OpenAPI 3.1 YAML and verifies structural integrity, resolved $refs,
  // client endpoint parity, security schemes, and refusal code completeness; no typechecker reads YAML.
  test("parses as valid OpenAPI 3.1.0 with resolved $refs and full client/refusal parity", () => {
    const raw = readFileSync("docs/openapi/mandate-v1.yaml", "utf8");
    const doc = Bun.YAML.parse(raw) as JsonObject;

    expect(doc.openapi).toBe("3.1.0");
    expect((doc.info as JsonObject).version).toBe(MANDATE_CONTRACT_VERSION);

    const refs = collectRefs(doc);
    expect(refs.length).toBeGreaterThan(20);
    for (const ref of refs) {
      expect(resolvePointer(doc, ref)).toBeDefined();
    }

    const paths = doc.paths as Record<string, Record<string, JsonObject>>;
    expect(Object.keys(paths)).toHaveLength(20);

    // Public JWKS endpoint requires no bearer auth
    expect(paths["/.well-known/jwks.json"]?.get?.security).toEqual([]);

    // Every endpoint called by createAuthorityClient is documented with matching HTTP method
    const clientRoutes: Array<[string, string]> = [
      ["/.well-known/jwks.json", "get"],
      ["/v1/mandates/roots", "post"],
      ["/v1/mandates/children", "post"],
      ["/v1/mandates/use", "post"],
      ["/v1/mandates/requests", "post"],
      ["/v1/mandates/requests", "get"],
      ["/v1/mandates/requests/{id}/sign", "post"],
      ["/v1/mandates/requests/{id}/claim", "get"],
      ["/v1/mandates/{id}/revoke", "post"],
      ["/v1/mandates/leaf", "post"],
    ];
    for (const [path, method] of clientRoutes) {
      expect(paths[path]?.[method]).toBeDefined();
      expect(typeof paths[path]![method]!.operationId).toBe("string");
    }

    // Security schemes cover bearer + one-time mandate-claim-token header
    const schemes = (doc.components as JsonObject).securitySchemes as Record<string, JsonObject>;
    expect(schemes.bearer?.scheme).toBe("bearer");
    expect(schemes.claimToken?.in).toBe("header");
    expect(schemes.claimToken?.name).toBe(MANDATE_CLAIM_TOKEN_HEADER);

    // Every core refusal and request-refusal code is present in the schema enums
    const schemas = (doc.components as JsonObject).schemas as Record<string, JsonObject>;
    expect(schemas.MandateRefusalCode?.enum).toEqual([...MANDATE_REFUSAL_CODES]);
    expect(schemas.MandateRequestRefusalCode?.enum).toEqual([...MANDATE_REQUEST_REFUSAL_CODES]);
  });
});
