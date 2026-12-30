import { describe, expect, test } from "bun:test";
import {
  exportPublicJwk,
  generateP256KeyPair,
  isMandateChildTerms,
  isMandateCnf,
  isMandatePrincipal,
  isMandateRequestTerms,
  isMandateRootRequest,
  isWebAuthnAssertion,
} from "../packages/core/src/index.js";

describe("closed wire contracts", () => {
  // admits: algorithmic: these validators guard Tier 2 authority inputs, which no vector suite reaches; an undeclared key must refuse, not drop.
  test("every contract validator accepts its declared keys and refuses one undeclared key", async () => {
    const jwk = await exportPublicJwk((await generateP256KeyPair()).publicKey);
    const terms = { exp: 2_000, max_depth: 1, max_uses: 1, scopes: ["mandate:role:tpm@1?work_ref=github:acme/repo"] };
    const member = { _tag: "member", member_id: "mem_1" };
    const contracts: ReadonlyArray<readonly [(v: unknown) => boolean, Record<string, unknown>]> = [
      [isMandateRootRequest, { ...terms, request_id: "r1", iat: 1_000, principal: member, cnf: { jwk } }],
      [isMandateRequestTerms, terms],
      [isMandateChildTerms, { ...terms, principal: { _tag: "session", session_id: "s1" } }],
      [isMandatePrincipal, member],
      [isMandatePrincipal, { _tag: "session", session_id: "s1" }],
      [isMandateCnf, { jwk }],
      [isWebAuthnAssertion, { credential_id: "a", client_data_json: "b", authenticator_data: "c", signature: "d", user_handle: "e" }],
    ];
    for (const [accepts, value] of contracts) {
      expect(accepts(value)).toBe(true);
      expect(accepts({ ...value, constraints: { geo_fence: "GB" } })).toBe(false);
      // JSON.parse can create an own `__proto__` key; it is undeclared like any other.
      expect(accepts(JSON.parse(`${JSON.stringify(value).slice(0, -1)},"__proto__":{}}`))).toBe(false);
    }
  });
});
