/** Shared fixtures: one user passkey, a fixed clock, and signed Mandate roots. */

import {
  exportPublicJwk,
  generateP256KeyPair,
  verifyOfflineProof,
  type MandateOfflineProof,
  type MandateRootRequest,
  type P256PublicJwk,
} from "@sibylline-labs/mandate";
import { createSoftAuthenticator, type SoftAuthenticator } from "@sibylline-labs/mandate/testing";
import { buildPaymentScope, PAYMENT_MANDATE_REGISTRY } from "@sibylline-labs/mandate-payments";
import type { LabStep } from "./types.js";

export const NOW = 1_800_000_000;
const RP_ID = "lab.example";

export interface Agent {
  readonly keys: CryptoKeyPair;
  readonly jwk: P256PublicJwk;
}

export interface World {
  readonly passkey: SoftAuthenticator;
  readonly user: Agent;
  readonly agent: Agent;
  readonly subAgent: Agent;
}

async function createAgent(): Promise<Agent> {
  const keys = await generateP256KeyPair();
  return { keys, jwk: await exportPublicJwk(keys.publicKey) };
}

export async function createWorld(): Promise<World> {
  const [passkey, user, agent, subAgent] = await Promise.all([
    createSoftAuthenticator({ rpId: RP_ID }),
    createAgent(),
    createAgent(),
    createAgent(),
  ]);
  return { passkey, user, agent, subAgent };
}

export const spend = (maxCents: number): string => buildPaymentScope({ maxCents, currency: "GBP" });

/** What a verifier in this world pins: the user's passkey is the only one enrolled. */
export const offlineOptions = ({ passkey }: Pick<World, "passkey">) => ({
  registry: PAYMENT_MANDATE_REGISTRY,
  expectedRpId: RP_ID,
  expectedOrigin: `https://${RP_ID}`,
  now: NOW,
  enrolledRootKeys: [passkey.publicKeyJwk],
});

export function rootRequest(scopes: ReadonlyArray<string>, holder: Agent): MandateRootRequest {
  return {
    request_id: "lab-root",
    iat: NOW,
    exp: NOW + 86_400,
    max_depth: 2,
    max_uses: 10,
    scopes,
    principal: { _tag: "member", member_id: "user" },
    cnf: { jwk: holder.jwk },
  };
}

/** Verify a proof for one purchase and return `"ok"` or the library's refusal code. */
export async function verifySpend(world: Pick<World, "passkey">, proof: MandateOfflineProof, amountMinor: number): Promise<string> {
  const result = await verifyOfflineProof(proof, { ...offlineOptions(world), requiredScope: spend(amountMinor) });
  return result.ok ? "ok" : result.code;
}

export const pounds = (minor: number): string => `£${Math.floor(minor / 100)}.${String(minor % 100).padStart(2, "0")}`;

export const step = (actor: string, action: string, outcome: LabStep["outcome"], detail: string): LabStep => ({
  actor,
  action,
  outcome,
  detail,
});
