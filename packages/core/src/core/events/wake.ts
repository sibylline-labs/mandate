/**
 * Queue records that wake a waiter when a mandate request is signed or a mandate is revoked.
 *
 * Records use the public `bus-envelope@1` field layout inside a `bus@1` queue record. They carry
 * ids only: never a handle, claim token, scope or amount. A consumer treats one as a hint to
 * re-read the authority, never as the authorization itself.
 *
 * `delivery_id` is derived from the entity, and each entity is signed or revoked once, so sending
 * the same transition twice yields the same id and consumers can drop the repeat.
 */

import { isMandateId, isMandateSignUrl, isNumericDate } from "../claims/index.js";
import { canonicalJson } from "../encoding/index.js";
import { holdsMandateBearer } from "../errors/index.js";

export const MANDATE_WAKE_RECORD = "bus@1";
export const MANDATE_WAKE_ENVELOPE = "bus-envelope@1";
export const MANDATE_WAKE_ACTOR_TRUST = ["operator", "ours", "external"] as const;
export type MandateWakeActorTrust = (typeof MANDATE_WAKE_ACTOR_TRUST)[number];

/** Cloudflare Workflows `waitForEvent` types, which may not contain the `.` of the envelope type. */
export const MANDATE_WORKFLOW_EVENT_TYPES = {
  "mandate.request": "mandate-request-signed",
  "mandate.node": "mandate-node-revoked",
} as const;

interface MandateWakeEnvelopeBase {
  readonly envelope: typeof MANDATE_WAKE_ENVELOPE;
  readonly subjects: ReadonlyArray<string>;
  readonly actor: string;
  readonly actor_trust: MandateWakeActorTrust;
  readonly url: string;
  readonly occurred_at: string;
  readonly delivery_id: string;
}

export interface MandateRequestWake extends MandateWakeEnvelopeBase {
  readonly type: "mandate.request";
  readonly action: "signed";
  readonly facts: { readonly request_id: string; readonly mandate_id: string };
}

export interface MandateNodeWake extends MandateWakeEnvelopeBase {
  readonly type: "mandate.node";
  readonly action: "revoked";
  readonly facts: { readonly mandate_id: string; readonly root_id: string };
}

export interface MandateWakeRecord<E = MandateRequestWake | MandateNodeWake> {
  readonly record: typeof MANDATE_WAKE_RECORD;
  /** The issuing authority's own org, as a bare ULID. */
  readonly org_id: string;
  readonly bus: E;
}

interface WakeContext {
  /** `org_<ULID>` or a bare ULID. */
  readonly org_id: string;
  /** Who acted. A value the envelope cannot carry is replaced by `unknown`. */
  readonly actor: string;
  readonly actor_trust: MandateWakeActorTrust;
  /** An `https://` page for the request or mandate, with no query and no bearer. */
  readonly url: string;
  /** Epoch seconds of the transition; a fraction keeps millisecond precision. */
  readonly at: number;
}

export interface MandateRequestSignedInput extends WakeContext {
  readonly request_id: string;
  readonly mandate_id: string;
}

export interface MandateNodeRevokedInput extends WakeContext {
  readonly mandate_id: string;
  readonly root_id: string;
}

const ACTOR_RE = /^[A-Za-z0-9][A-Za-z0-9._:[\]-]{0,127}$/;

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function base(input: WakeContext, ids: ReadonlyArray<string>) {
  const orgId = typeof input.org_id === "string" ? input.org_id.replace(/^org_/, "") : "";
  if (
    !isMandateId(orgId) ||
    !ids.every(isMandateId) ||
    typeof input.actor !== "string" ||
    !isMandateSignUrl(input.url) ||
    !isNumericDate(Math.floor(input.at)) ||
    !MANDATE_WAKE_ACTOR_TRUST.includes(input.actor_trust)
  ) {
    throw new TypeError("mandate wake event: invalid input");
  }
  return {
    orgId,
    fields: {
      envelope: MANDATE_WAKE_ENVELOPE,
      actor: ACTOR_RE.test(input.actor) && !holdsMandateBearer(input.actor) ? input.actor : "unknown",
      actor_trust: input.actor_trust,
      url: input.url,
      occurred_at: new Date(Math.round(input.at * 1000)).toISOString(),
    },
  } as const;
}

/** Build the record for a request that was just signed. Send it after the signature commits. */
export function mandateRequestSignedEvent(input: MandateRequestSignedInput): MandateWakeRecord<MandateRequestWake> {
  const { request_id, mandate_id } = input;
  const { orgId, fields } = base(input, [request_id, mandate_id]);
  return {
    record: MANDATE_WAKE_RECORD,
    org_id: orgId,
    bus: {
      ...fields,
      type: "mandate.request",
      action: "signed",
      subjects: [`mandate:request:${request_id}`, `mandate:node:${mandate_id}`],
      delivery_id: `mandate:request:${request_id}:signed`,
      facts: { request_id, mandate_id },
    },
  };
}

/**
 * Build the record for one revoked mandate. A cascade sends one per mandate it ended, so a waiter
 * on a descendant wakes without knowing its ancestors.
 */
export function mandateNodeRevokedEvent(input: MandateNodeRevokedInput): MandateWakeRecord<MandateNodeWake> {
  const { mandate_id, root_id } = input;
  const { orgId, fields } = base(input, [mandate_id, root_id]);
  return {
    record: MANDATE_WAKE_RECORD,
    org_id: orgId,
    bus: {
      ...fields,
      type: "mandate.node",
      action: "revoked",
      subjects: [`mandate:node:${mandate_id}`],
      delivery_id: `mandate:node:${mandate_id}:revoked`,
      facts: { mandate_id, root_id },
    },
  };
}

/**
 * Parse an untrusted queue body, or return `null`. Every known field must agree with the ids in
 * `facts`; fields this version does not know are dropped, so a later optional fact still parses.
 */
export function parseMandateWakeRecord(raw: unknown): MandateWakeRecord | null {
  try {
    if (!isRecord(raw) || !isRecord(raw.bus) || !isRecord(raw.bus.facts)) return null;
    const { bus } = raw;
    if (typeof bus.occurred_at !== "string") return null;
    const input: unknown = {
      ...raw.bus.facts,
      org_id: raw.org_id, actor: bus.actor, actor_trust: bus.actor_trust, url: bus.url, at: Date.parse(bus.occurred_at) / 1000,
    };
    const built =
      bus.type === "mandate.request"
        ? mandateRequestSignedEvent(input as MandateRequestSignedInput)
        : bus.type === "mandate.node"
          ? mandateNodeRevokedEvent(input as MandateNodeRevokedInput)
          : null;
    if (built === null || raw.record !== built.record || raw.org_id !== built.org_id) return null;
    const agrees = Object.entries(built.bus).every(([key, value]) => key === "facts" || canonicalJson(bus[key]) === canonicalJson(value));
    return agrees ? built : null;
  } catch {
    return null;
  }
}
