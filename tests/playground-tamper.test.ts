import { describe, expect, test } from "bun:test";
import {
  attenuateOfflineProof,
  generateUlid,
  verifyOfflineProof,
  type OfflineErrorCode,
} from "@sibylline-labs/mandate";
import { createSoftAuthenticator } from "@sibylline-labs/mandate/testing";
import { EdgePopController, type EdgePopScenario } from "../playground/src/edge-pop.js";
import { applyTamper } from "../playground/src/tamper.js";

describe("playground tamper lab helpers", () => {
  // admits: algorithmic: verifies each single-byte tamper mutation targets its exact field/bit
  // and triggers the expected WebCrypto refusal code while leaving the valid proof untouched.
  test("each tamper transform triggers its exact expected OfflineErrorCode without mutating the valid proof", async () => {
    const auth = await createSoftAuthenticator({ rpId: "localhost", origin: "http://localhost:4173" });
    const holder = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const holderJwkRaw = await crypto.subtle.exportKey("jwk", holder.publicKey);
    const holderPub = { kty: "EC" as const, crv: "P-256" as const, x: holderJwkRaw.x!, y: holderJwkRaw.y! };

    const now = Math.floor(Date.now() / 1000);
    const rootProof = await auth.signRootProof({
      request_id: generateUlid(),
      iat: now,
      exp: now + 3600,
      max_depth: 2,
      max_uses: 5,
      scopes: ["mandate:tool:call?max_amount=5000&tool=refund"],
      principal: { _tag: "member", member_id: `mem_${generateUlid()}` },
      cnf: { jwk: holderPub },
    });

    const atten = await attenuateOfflineProof(
      rootProof,
      holder.privateKey,
      {
        scopes: ["mandate:tool:call?max_amount=1500&tool=refund"],
        max_depth: 1,
        max_uses: 2,
        exp: now + 900,
      },
      { expectedRpId: "localhost" },
    );
    expect(atten.ok).toBe(true);
    if (!atten.ok) return;
    const chained = atten.proof;
    const beforeSnapshot = JSON.stringify(chained);

    const cases: Array<["scope-byte" | "signature-byte" | "clear-uv" | "child-link-byte", OfflineErrorCode]> = [
      ["scope-byte", "challenge_mismatch"],
      ["signature-byte", "invalid_signature"],
      ["clear-uv", "user_verification_required"],
      ["child-link-byte", "invalid_signature"],
    ];

    for (const [kind, expectedCode] of cases) {
      const outcome = applyTamper(chained, kind);
      expect(outcome.expectedCode).toBe(expectedCode);
      const check = await verifyOfflineProof(outcome.proof, { expectedRpId: "localhost", enrolledRootKeys: [chained.root.public_key_jwk] });
      expect(check.ok).toBe(false);
      if (!check.ok) {
        expect(check.code).toBe(expectedCode);
      }
    }

    // Valid snapshot was never mutated
    expect(JSON.stringify(chained)).toBe(beforeSnapshot);
    const stillValid = await verifyOfflineProof(chained, { expectedRpId: "localhost", enrolledRootKeys: [chained.root.public_key_jwk] });
    expect(stillValid.ok).toBe(true);
  });

  // admits: integration: the SDK origin option is optional, so no type catches an Edge PoP scenario that
  // stops forwarding it and lets a proof signed on a sibling origin of the same RP ID through.
  test("every Edge PoP scenario that presents a PoP refuses a root signed on another origin", async () => {
    const auth = await createSoftAuthenticator({ rpId: "localhost", origin: "https://localhost:8443" });
    const holder = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const { x, y } = await crypto.subtle.exportKey("jwk", holder.publicKey);
    const publicJwk = { kty: "EC" as const, crv: "P-256" as const, x: x!, y: y! };
    const now = Math.floor(Date.now() / 1000);
    const proof = await auth.signRootProof({
      request_id: generateUlid(),
      iat: now,
      exp: now + 3600,
      max_depth: 0,
      max_uses: 5,
      scopes: ["mandate:http:request?methods=GET&target=url:api.bank.example/v1/accounts/acct_42"],
      principal: { _tag: "member", member_id: `mem_${generateUlid()}` },
      cnf: { jwk: publicJwk },
    });
    const run = async (scenario: EdgePopScenario, origin: string): Promise<string> => {
      const { result } = await new EdgePopController().run(scenario, {
        proof,
        holder: { privateKey: holder.privateKey, publicJwk, thumbprint: "" },
        rpId: "localhost",
        origin,
        enrolledRootKeys: [auth.publicKeyJwk],
        targetUrl: "https://api.bank.example/v1/accounts/acct_42",
        altPathUrl: "https://api.bank.example/v1/transfers",
      });
      return result.ok ? "allowed" : result.code;
    };

    expect(await run("authorized-get", "https://localhost:8443")).toBe("allowed");
    for (const scenario of ["authorized-get", "replay-diff-path", "flip-pop-byte", "replay-same-jti"] as const) {
      expect(`${scenario}: ${await run(scenario, "http://localhost:4173")}`).toBe(`${scenario}: origin_mismatch`);
    }
  });
});
