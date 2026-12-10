import { useEffect, useMemo, useRef, useState } from "react";
import { array, object, string } from "apps";
import { createAppClient, mutationReference, queryReference } from "apps/client";
import { useAppQuery } from "apps/react";
import type {
  agentcardCloseCard,
  agentcardIssueCard,
  agentcardListCards,
  agentcardTestCharge,
  agentcardTestFund,
  agentcardWallet,
  briefListTopics,
  briefRead,
  crossmintCheckoutCancel,
  crossmintCheckoutPay,
  crossmintCheckoutPoll,
  crossmintCheckoutStart,
  crossmintCheckoutSubmitForm,
  crossmintListCards,
  mandateGetUiConfig,
  mandateRevokeRoot,
  mandateSetBuyer,
  mandateSimulateAttack,
  mandateStoreProof,
  status,
} from "../index.js";
import {
  AgentCardResult,
  BriefReadResult,
  BriefTopicSummary,
  CheckoutActionResult,
  CrossmintCardsResult,
  RevokeCascadeResult,
  SimulateAttackResult,
  StatusSummary,
  StoreProofResult,
  UiConfigResult,
} from "../schema.js";
import type { EphemeralHolderKey } from "./passkey.js";

function defaultOrigin(rpId: string): string {
  const local = rpId === "localhost" || rpId.endsWith(".localhost") || rpId === "127.0.0.1";
  return `${local ? "http" : "https"}://${rpId}`;
}

export function useMandatePay() {
  const client = useMemo(() => createAppClient(), []);
  useEffect(() => () => { void client.dispose(); }, [client]);

  const statusAtom = useMemo(
    () => client.queryAtom(queryReference<typeof status>("status"), {}, StatusSummary),
    [client],
  );
  const uiConfigAtom = useMemo(
    () => client.queryAtom(queryReference<typeof mandateGetUiConfig>("mandate.getUiConfig"), {}, UiConfigResult),
    [client],
  );
  const topicsAtom = useMemo(
    () => client.queryAtom(queryReference<typeof briefListTopics>("brief.listTopics"), {}, array(BriefTopicSummary)),
    [client],
  );
  const cardsAtom = useMemo(
    () => client.queryAtom(queryReference<typeof crossmintListCards>("crossmint.listCards"), {}, CrossmintCardsResult),
    [client],
  );
  const acWalletAtom = useMemo(
    () => client.queryAtom(queryReference<typeof agentcardWallet>("agentcard.wallet"), {}, AgentCardResult),
    [client],
  );
  const acCardsAtom = useMemo(
    () => client.queryAtom(queryReference<typeof agentcardListCards>("agentcard.listCards"), { limit: 20 }, AgentCardResult),
    [client],
  );

  const statusQ = useAppQuery(statusAtom);
  const uiConfigQ = useAppQuery(uiConfigAtom);
  const topicsQ = useAppQuery(topicsAtom);
  const cardsQ = useAppQuery(cardsAtom);
  const acWalletQ = useAppQuery(acWalletAtom);
  const acCardsQ = useAppQuery(acCardsAtom);

  const [killBanner, setKillBanner] = useState<string | null>(null);
  const [revoking, setRevoking] = useState(false);
  const holderKeysRef = useRef<Map<string, EphemeralHolderKey>>(new Map());
  const [, bumpHolderVersion] = useState(0);

  const rpId =
    (typeof window !== "undefined" && window.location.hostname) ||
    uiConfigQ.data?.rpId ||
    "localhost";
  const origin =
    (typeof window !== "undefined" && window.location.origin) ||
    uiConfigQ.data?.origin ||
    defaultOrigin(rpId);

  const uiConfig = uiConfigQ.data ?? {
    rpId,
    origin,
    crossmintEnv: statusQ.data?.crossmintEnv ?? "production",
    crossmintLinked: statusQ.data?.crossmintLinked ?? false,
    agentcardLinked: statusQ.data?.agentcardLinked ?? false,
    activeBuyerId: statusQ.data?.activeBuyerId ?? "buyer-1",
  };

  async function refreshCore() {
    await Promise.all([
      client.query(queryReference<typeof status>("status"), {}, StatusSummary),
      client.query(queryReference<typeof mandateGetUiConfig>("mandate.getUiConfig"), {}, UiConfigResult),
    ]);
  }

  async function handleRevokeRoot(rootDigest?: string) {
    setRevoking(true);
    try {
      const res = await client.mutate(
        mutationReference<typeof mandateRevokeRoot>("mandate.revokeRoot"),
        rootDigest ? { rootDigest } : {},
        RevokeCascadeResult,
      );
      setKillBanner(
        `Kill-switch executed: revoked ${res.revokedMandateCount} Mandate record(s) across ${res.revokedRoots.length} root(s), cascaded ${res.cascadedResources.length} rail resource(s).`,
      );
      await refreshCore();
    } finally {
      setRevoking(false);
    }
  }

  return {
    rpId,
    origin,
    uiConfig,
    statusQ,
    topicsQ,
    cardsQ,
    acWalletQ,
    acCardsQ,
    killBanner,
    setKillBanner,
    revoking,
    holderKeys: holderKeysRef.current,
    saveHolderKey: (rootDigest: string, key: EphemeralHolderKey) => {
      holderKeysRef.current.set(rootDigest, key);
      bumpHolderVersion((n) => n + 1);
    },
    handleRevokeRoot,
    storeProof: (input: { proofJson: string; label?: string; kind?: string; buyerId?: string }) =>
      client.mutate(mutationReference<typeof mandateStoreProof>("mandate.storeProof"), input, StoreProofResult),
    setBuyer: async (buyerId: string) => {
      await client.mutate(
        mutationReference<typeof mandateSetBuyer>("mandate.setBuyer"),
        { buyerId },
        object({ activeBuyerId: string() }),
      );
      await refreshCore();
    },
    refreshCards: async () => {
      await client.query(queryReference<typeof crossmintListCards>("crossmint.listCards"), {}, CrossmintCardsResult);
    },
    refreshAgentCard: async () => {
      await Promise.all([
        client.query(queryReference<typeof agentcardWallet>("agentcard.wallet"), {}, AgentCardResult),
        client.query(queryReference<typeof agentcardListCards>("agentcard.listCards"), { limit: 20 }, AgentCardResult),
      ]);
    },
    issueVirtualCard: (amountCents: number, currency: string) =>
      client.mutate(
        mutationReference<typeof agentcardIssueCard>("agentcard.issueCard"),
        { amountCents, currency, type: "single_use" },
        AgentCardResult,
      ),
    closeVirtualCard: (cardId: string) =>
      client.mutate(mutationReference<typeof agentcardCloseCard>("agentcard.closeCard"), { cardId }, AgentCardResult),
    testFundWallet: (amountCents: number) =>
      client.mutate(mutationReference<typeof agentcardTestFund>("agentcard.testFund"), { amountCents }, AgentCardResult),
    testChargeCard: (cardId: string, amountCents: number) =>
      client.mutate(
        mutationReference<typeof agentcardTestCharge>("agentcard.testCharge"),
        { cardId, amountCents, merchant: "Curzon Victoria" },
        AgentCardResult,
      ),
    startCheckout: (input: { startUrl: string; task: string; maxCostCents: number; currency: string; mandateId?: string }) =>
      client.mutate(mutationReference<typeof crossmintCheckoutStart>("crossmint.checkoutStart"), input, CheckoutActionResult),
    pollCheckout: (runId: string) =>
      client.mutate(mutationReference<typeof crossmintCheckoutPoll>("crossmint.checkoutPoll"), { runId }, CheckoutActionResult),
    submitCheckoutForm: (input: { runId: string; requestId: string; answers: Record<string, unknown> }) =>
      client.mutate(
        mutationReference<typeof crossmintCheckoutSubmitForm>("crossmint.checkoutSubmitForm"),
        input as never,
        CheckoutActionResult,
      ),
    payCheckout: (input: {
      runId: string;
      requestId: string;
      paymentMethodId: string;
      amountCents: number;
      currency: string;
      merchantName: string;
      merchantUrl: string;
      merchantCountryCode: string;
      mandateId?: string;
      orderIntentId?: string;
    }) => client.mutate(mutationReference<typeof crossmintCheckoutPay>("crossmint.checkoutPay"), input, CheckoutActionResult),
    cancelCheckout: (runId: string) =>
      client.mutate(mutationReference<typeof crossmintCheckoutCancel>("crossmint.checkoutCancel"), { runId }, CheckoutActionResult),
    readBrief: (topic: string) =>
      client.mutate(mutationReference<typeof briefRead>("brief.read"), { topic }, BriefReadResult),
    simulateAttack: () =>
      client.mutate(mutationReference<typeof mandateSimulateAttack>("mandate.simulateAttack"), {}, SimulateAttackResult),
  };
}
