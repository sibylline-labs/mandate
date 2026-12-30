/**
 * Unified Mandate v1 Payment Gate shared across Crossmint and AgentCard adapters.
 *
 * Runs all async cryptographic verification first, then enforces revocation,
 * idempotency reconciliation, per-hop cumulative spend ceilings, and offline
 * `max_uses` synchronously before any upstream rail `fetch()` fires.
 */

import {
  createAuthorityClient,
  createMemoryReplayStore,
  signHttpRequest,
  type HttpRequestLike,
  type MandateJwks,
  type MandateNarrowsCtx,
  type MandateOfflineProof,
  type P256PrivateJwk,
  type ReplayStore,
  type SignedHttpRequest,
  type SignHttpRequestOptions,
} from "@sibylline-labs/mandate";
import { createKeyedQueue, verifyOnlineCredential } from "./gate-online.js";
import { makePaymentDenial, verifyPaymentCredential, type VerifiedPaymentCrypto, type VerifyCredentialContext } from "./gate-verify.js";
import {
  buildPaymentScope,
  isValidIdempotencyKey,
  parsePaymentScopeMax,
  PAYMENT_MANDATE_REGISTRY,
} from "./scopes.js";
import { createMemoryIdempotencyStore, createMemoryPaymentStateStore } from "./store.js";
import type {
  CascadeResourceOutcome,
  CascadeRevokeResult,
  PaymentAuthorityLike,
  PaymentAuthorizeInput,
  PaymentAuthorizeResult,
  PaymentDenial,
  PaymentGate,
  PaymentGateOptions,
  PaymentRailKind,
  RailResourceCancelHandler,
} from "./types.js";

/** Sign an outgoing payment proxy HTTP request with the leaf Mandate's `cnf.jwk` private key. */
export async function signPaymentRequest(
  request: HttpRequestLike,
  proof: MandateOfflineProof,
  leafPrivateKey: CryptoKey | P256PrivateJwk,
  options: SignHttpRequestOptions = {},
): Promise<SignedHttpRequest> {
  return signHttpRequest(request, proof, leafPrivateKey, options);
}

/** Construct a lazy Mandate Payment Gate shared across payment-rail adapters. */
export function createPaymentMandateGate(options: PaymentGateOptions = {}): PaymentGate {
  const registry = options.registry ?? options.offline?.registry ?? PAYMENT_MANDATE_REGISTRY;
  const refContains = options.refContains ?? options.offline?.refContains ?? options.offline?.workRefContains;
  const narrowsCtx: MandateNarrowsCtx = { registry, ...(refContains !== undefined ? { refContains } : {}) };
  const stateStore = options.stateStore ?? createMemoryPaymentStateStore();
  const nowFn = options.now ?? (() => Math.floor(Date.now() / 1000));
  const idempotencyStore = options.idempotencyStore ?? createMemoryIdempotencyStore(nowFn);
  const replayStore: ReplayStore = options.replayStore ?? createMemoryReplayStore();
  const cancelHandlers = new Map<string, RailResourceCancelHandler>();
  const onlineRootScopes = new Map<string, Set<string>>();
  const inTurn = createKeyedQueue();
  let nextCancelHandlerSeq = 0;

  let cachedAuthority: PaymentAuthorityLike | null = null;
  let cachedJwks: MandateJwks | null = options.online?.verifyStamp?.jwks ?? null;

  const getAuthority = (): PaymentAuthorityLike | null => {
    if (options.online === undefined) return null;
    if (options.online.authority !== undefined) return options.online.authority;
    if (options.online.client !== undefined) {
      cachedAuthority ??= createAuthorityClient(options.online.client);
      return cachedAuthority;
    }
    return null;
  };

  function commitSynchronousGuards(
    input: PaymentAuthorizeInput,
    { grant, hopBudgets, offlineUseChecks }: VerifiedPaymentCrypto,
    scopedIdempotencyKey: string | null,
    secrets: ReadonlyArray<string>,
  ): PaymentAuthorizeResult {
    if (stateStore.isRevoked(grant.rootId)) {
      return makePaymentDenial("revoked", "Mandate root has been revoked", secrets, false);
    }

    if (scopedIdempotencyKey !== null) {
      const existing = idempotencyStore.get(scopedIdempotencyKey);
      if (existing !== undefined) {
        return makePaymentDenial(
          "idempotency_conflict",
          `Idempotency key already recorded with status "${existing.status}"`,
          secrets,
          false,
        );
      }
    }

    let reservationId: string | null = null;
    if (input.reserveSpend) {
      const reserved = stateStore.reserveSpend(hopBudgets, input.amountCents);
      if (!reserved.ok) {
        return makePaymentDenial(
          "cap_exceeded",
          `Draw of ${input.amountCents} ${input.currency} exceeds cumulative cap ${reserved.capCents} (already spent ${reserved.spentCents})`,
          secrets,
          false,
        );
      }
      reservationId = reserved.reservationId;

      if (offlineUseChecks.length > 0 && !stateStore.incrementUses(offlineUseChecks)) {
        stateStore.releaseSpend(reservationId);
        return makePaymentDenial("exhausted", "Offline mandate max_uses budget exhausted", secrets, false);
      }
    }

    if (scopedIdempotencyKey !== null) {
      const claimed = idempotencyStore.claimPending({
        key: scopedIdempotencyKey,
        rail: input.rail,
        operation: input.operation,
        amountCents: input.amountCents,
        currency: input.currency,
        rootId: grant.rootId,
        chainDigest: grant.chainDigest,
      });
      if (!claimed.ok) {
        if (reservationId !== null) stateStore.releaseSpend(reservationId);
        return makePaymentDenial(
          "idempotency_conflict",
          `Idempotency key already recorded with status "${claimed.existing.status}"`,
          secrets,
          false,
        );
      }
    }

    return { ok: true, grant, reservationId, scopedIdempotencyKey };
  }

  return {
    registry,
    stateStore,
    idempotencyStore,
    releaseReservation: (reservationId) => {
      if (reservationId !== null) stateStore.releaseSpend(reservationId);
    },
    registerCancelHandler: (rail, handler) => {
      nextCancelHandlerSeq += 1;
      const key = `${rail}#${nextCancelHandlerSeq}`;
      cancelHandlers.set(key, handler);
      cancelHandlers.set(rail, handler);
      return key;
    },
    registerRootCap: (rootId, scope, capCents) => {
      const signedMax = parsePaymentScopeMax(scope, registry);
      if (signedMax === null) {
        throw new TypeError("registerRootCap: scope must be a canonical payments:spend scope");
      }
      const parsedCap = capCents ?? signedMax;
      if (!Number.isSafeInteger(parsedCap) || parsedCap < 0) {
        throw new TypeError("registerRootCap: capCents must be a whole number of minor units");
      }
      const scopes = onlineRootScopes.get(rootId) ?? new Set<string>();
      scopes.add(scope);
      onlineRootScopes.set(rootId, scopes);
      stateStore.registerRootCap(rootId, scope, parsedCap);
    },
    authorize: async (input): Promise<PaymentAuthorizeResult> => {
      const secrets = input.credential.kind === "online" ? [input.credential.handle] : [];
      if (!Number.isSafeInteger(input.amountCents) || input.amountCents < 1) {
        return makePaymentDenial("invalid_structure", "Payment amountCents must be a positive safe integer", secrets, true);
      }
      let requiredScope: string;
      try {
        requiredScope = buildPaymentScope({
          maxCents: input.amountCents,
          currency: input.currency,
          ...(input.merchant !== undefined ? { merchant: input.merchant } : {}),
          rail: input.rail,
        });
      } catch {
        return makePaymentDenial("scope_mapping_failed", "Unable to build canonical payments:spend scope", secrets, true);
      }

      let scopedIdempotencyKey: string | null = null;
      if (input.idempotencyKey !== undefined) {
        if (!isValidIdempotencyKey(input.idempotencyKey)) {
          return makePaymentDenial(
            "invalid_structure",
            "Idempotency-Key must be 1..255 safe characters without bearer prefixes",
            secrets,
            true,
          );
        }
        const ns = input.idempotencyNamespace ?? `${input.rail}:${input.operation}`;
        scopedIdempotencyKey = `${ns}:${input.idempotencyKey}`;
      }

      const ctx: VerifyCredentialContext = {
        options,
        registry,
        narrowsCtx,
        replayStore,
        stateStore,
        idempotencyStore,
        scopedIdempotencyKey,
        onlineRootScopes,
        getAuthority,
        getJwks: () => cachedJwks,
        setJwks: (jwks) => {
          cachedJwks = jwks;
        },
        now: nowFn(),
      };
      const { credential } = input;
      const commit = (verified: VerifiedPaymentCrypto | PaymentDenial): PaymentAuthorizeResult =>
        verified.ok ? commitSynchronousGuards(input, verified, scopedIdempotencyKey, secrets) : verified;
      if (credential.kind !== "online") {
        return commit(await verifyPaymentCredential(input, credential, requiredScope, secrets, ctx));
      }
      return inTurn(scopedIdempotencyKey, async () =>
        commit(await verifyOnlineCredential(input, credential, requiredScope, secrets, ctx)),
      );
    },
    revokeRoot: async (rootId, revokeOpts): Promise<CascadeRevokeResult> => {
      stateStore.markRevoked(rootId);

      let authorityRevoked: ReadonlyArray<string> = [];
      const authority = getAuthority();
      const targetMandateId = revokeOpts?.mandateId ?? rootId;
      if (authority?.revoke !== undefined) {
        try {
          const res = await authority.revoke(targetMandateId, revokeOpts?.holder);
          authorityRevoked = res.revoked;
        } catch {
          authorityRevoked = [];
        }
      }

      const active = stateStore.listActiveResources(rootId);
      const outcomes: Array<CascadeResourceOutcome> = [];
      for (const resource of active) {
        const handler =
          (resource.handlerKey !== undefined ? cancelHandlers.get(resource.handlerKey) : undefined) ??
          cancelHandlers.get(resource.rail);
        if (handler === undefined) {
          outcomes.push({
            rail: resource.rail,
            kind: resource.kind,
            resourceId: resource.resourceId,
            ok: false,
            detail: `No cancel handler registered for rail ${resource.rail}`,
          });
          continue;
        }
        try {
          const out = await handler(resource);
          if (out.ok) stateStore.markResourceClosed(resource.resourceId);
          outcomes.push({
            rail: resource.rail,
            kind: resource.kind,
            resourceId: resource.resourceId,
            ok: out.ok,
            ...(out.status !== undefined ? { status: out.status } : {}),
            ...(out.detail !== undefined ? { detail: out.detail } : {}),
          });
        } catch (err) {
          const name = err instanceof Error ? err.name : "CancelError";
          outcomes.push({
            rail: resource.rail,
            kind: resource.kind,
            resourceId: resource.resourceId,
            ok: false,
            detail: `Cascade cancellation threw (${name})`,
          });
        }
      }

      return { rootId, authorityRevoked, resources: outcomes };
    },
  };
}
