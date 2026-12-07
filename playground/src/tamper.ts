/**
 * Deterministic 1-byte tamper transforms for the Passkey Playground Tamper Lab.
 *
 * Every transform deep-clones the input bundle so the valid snapshot stays immutable.
 */

import { base64UrlDecode, base64UrlEncode, type MandateOfflineProof } from "@sibylline-labs/mandate";

export type TamperKind = "scope-byte" | "signature-byte" | "clear-uv" | "child-link-byte";

export interface TamperOutcome {
  readonly kind: TamperKind;
  readonly summary: string;
  readonly expectedCode: string;
  readonly proof: MandateOfflineProof;
}

function cloneProof(proof: MandateOfflineProof): {
  version: "mandate-proof@1";
  root: {
    request: {
      request_id: string;
      iat: number;
      exp: number;
      max_depth: number;
      max_uses: number;
      scopes: string[];
      principal: { _tag: "member"; member_id: string };
      cnf?: { jwk: { kty: "EC"; crv: "P-256"; x: string; y: string } };
    };
    public_key_jwk: { kty: "EC"; crv: "P-256"; x: string; y: string };
    webauthn: {
      rpId?: string;
      credentialId: string;
      authenticatorData: string;
      clientDataJSON: string;
      signature: string;
    };
  };
  links: string[];
} {
  return JSON.parse(JSON.stringify(proof));
}

function flipSingleByte(b64u: string, byteIndex?: number): string {
  const bytes = base64UrlDecode(b64u);
  if (bytes === null || bytes.length === 0) {
    throw new Error("Cannot flip a byte in empty or invalid base64url input");
  }
  const idx = byteIndex !== undefined
    ? Math.max(0, Math.min(bytes.length - 1, byteIndex))
    : Math.floor(bytes.length / 2);
  const mutated = new Uint8Array(bytes);
  mutated[idx] = mutated[idx]! ^ 0x01;
  return base64UrlEncode(mutated);
}

function mutateLastChar(text: string): string {
  if (text.length === 0) return "x";
  const last = text.charCodeAt(text.length - 1);
  if (last >= 48 && last <= 57) {
    const nextDigit = last === 57 ? "8" : String.fromCharCode(last + 1);
    return text.slice(0, -1) + nextDigit;
  }
  const replacement = last === 122 ? "y" : "z";
  return text.slice(0, -1) + replacement;
}

/** Mutate 1 character inside `root.request.scopes[0]` after signing (breaks WebAuthn challenge digest). */
export function tamperScopeByte(proof: MandateOfflineProof): TamperOutcome {
  const next = cloneProof(proof);
  const first = next.root.request.scopes[0] ?? "mandate:tool:call?tool=demo";
  const mutated = mutateLastChar(first);
  next.root.request.scopes[0] = mutated;
  return {
    kind: "scope-byte",
    summary: `Mutated 1 byte in root.request.scopes[0] ("${first}" -> "${mutated}")`,
    expectedCode: "challenge_mismatch",
    proof: next,
  };
}

/** Flip 1 bit in `root.webauthn.signature` (breaks ECDSA P-256 verification). */
export function tamperSignatureByte(proof: MandateOfflineProof): TamperOutcome {
  const next = cloneProof(proof);
  next.root.webauthn.signature = flipSingleByte(next.root.webauthn.signature);
  return {
    kind: "signature-byte",
    summary: "Flipped 1 bit inside root.webauthn.signature (ASN.1 DER ECDSA P-256)",
    expectedCode: "invalid_signature",
    proof: next,
  };
}

/** Clear the UV (User Verification, bit 2 = 0x04) flag in `authenticatorData[32]`. */
export function tamperClearUvBit(proof: MandateOfflineProof): TamperOutcome {
  const next = cloneProof(proof);
  const authData = base64UrlDecode(next.root.webauthn.authenticatorData);
  if (authData === null || authData.length < 37) {
    throw new Error("authenticatorData is shorter than 37 bytes");
  }
  const mutated = new Uint8Array(authData);
  mutated[32] = mutated[32]! & ~0x04;
  next.root.webauthn.authenticatorData = base64UrlEncode(mutated);
  return {
    kind: "clear-uv",
    summary: "Cleared UV bit (0x04) in root.webauthn.authenticatorData[32]",
    expectedCode: "user_verification_required",
    proof: next,
  };
}

/** Flip 1 bit in the ES256 signature segment of the latest child delegation link JWS. */
export function tamperChildLinkByte(proof: MandateOfflineProof): TamperOutcome {
  const next = cloneProof(proof);
  if (next.links.length === 0) {
    throw new Error("Attenuate at least one child link first to tamper a child JWS.");
  }
  const idx = next.links.length - 1;
  const parts = next.links[idx]!.split(".");
  if (parts.length !== 3) {
    throw new Error("Child link is not a 3-segment compact JWS.");
  }
  parts[2] = flipSingleByte(parts[2]!);
  next.links[idx] = parts.join(".");
  return {
    kind: "child-link-byte",
    summary: `Flipped 1 bit in links[${idx}] ES256 JWS signature`,
    expectedCode: "invalid_signature",
    proof: next,
  };
}

export function applyTamper(proof: MandateOfflineProof, kind: TamperKind): TamperOutcome {
  switch (kind) {
    case "scope-byte":
      return tamperScopeByte(proof);
    case "signature-byte":
      return tamperSignatureByte(proof);
    case "clear-uv":
      return tamperClearUvBit(proof);
    case "child-link-byte":
      return tamperChildLinkByte(proof);
  }
}
