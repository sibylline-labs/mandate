import { useRef, useState } from "react";
import { CreditCard, Plus, RefreshCw, ShieldAlert } from "lucide-react";
import type { Infer } from "apps";
import type { AgentCardResult, CrossmintCardsResult, UiConfigResult } from "../schema.js";
import { AgentCardPanel } from "./agentcard-panel.js";
import { BuyerSwitcher } from "./buyer-switcher.js";
import {
  CrossmintCvcRecollection,
  CrossmintPaymentMethodManagement,
  CrossmintSdkShell,
  MANDATE_CROSSMINT_APPEARANCE,
  MANDATE_CROSSMINT_APPEARANCE_DARK,
  type CrossmintPaymentMethod,
  type CrossmintPaymentMethodManagementRef,
} from "./crossmint-panel.js";

type UiConfigDto = Infer<typeof UiConfigResult>;
type CrossmintCardsDto = Infer<typeof CrossmintCardsResult>;
type AgentCardResultDto = Infer<typeof AgentCardResult>;
const CROSSMINT_ALLOWED_MODES: Array<"new" | "existing"> = ["new", "existing"];

export function CardsTab({
  isDark = false,
  uiConfig,
  cardsResult,
  agentcardWallet,
  agentcardCards,
  onSetBuyer,
  onRefreshCards,
  onRefreshAgentCard,
  onIssueVirtualCard,
  onCloseVirtualCard,
  onTestFundWallet,
  onTestChargeCard,
}: {
  isDark?: boolean;
  uiConfig: UiConfigDto;
  cardsResult: CrossmintCardsDto | null;
  agentcardWallet: AgentCardResultDto | null;
  agentcardCards: AgentCardResultDto | null;
  onSetBuyer: (buyerId: string) => Promise<void>;
  onRefreshCards: () => Promise<void>;
  onRefreshAgentCard: () => Promise<void>;
  onIssueVirtualCard: (amountCents: number, currency: string) => Promise<AgentCardResultDto>;
  onCloseVirtualCard: (cardId: string) => Promise<AgentCardResultDto>;
  onTestFundWallet: (amountCents: number) => Promise<AgentCardResultDto>;
  onTestChargeCard: (cardId: string, amountCents: number) => Promise<AgentCardResultDto>;
}) {
  const [buyerDraft, setBuyerDraft] = useState(uiConfig.activeBuyerId);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [showAddCard, setShowAddCard] = useState(false);
  const [recollectPmId, setRecollectPmId] = useState<string | null>(null);
  const pmRef = useRef<CrossmintPaymentMethodManagementRef | null>(null);
  const [pmReady, setPmReady] = useState(false);
  const [pmComplete, setPmComplete] = useState(false);

  async function applyBuyer(next: string) {
    setBusy(true);
    try {
      await onSetBuyer(next);
      setBuyerDraft(next);
      setNotice(`Switched active buyer handle to "${next}".`);
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveOrSelectCard() {
    if (!pmRef.current) return;
    setBusy(true);
    try {
      const res = await pmRef.current.submit();
      if (res.status === "saved" || res.status === "selected") {
        setShowAddCard(false);
        setNotice(`Payment method ${res.paymentMethod.paymentMethodId} ${res.status}.`);
        await onRefreshCards();
      } else {
        setNotice(`${res.status}: ${res.message}`);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <BuyerSwitcher
        activeBuyerId={uiConfig.activeBuyerId}
        buyerDraft={buyerDraft}
        setBuyerDraft={setBuyerDraft}
        busy={busy}
        onApplyBuyer={applyBuyer}
      />

      {notice && (
        <div className="syb-sunken border-[var(--syb-gold)]/40 px-3.5 py-2 text-xs text-[var(--syb-ink-2)]">
          {notice}
        </div>
      )}

      <div className="grid gap-5 lg:grid-cols-2">
        <section className="syb-panel p-4 sm:p-6 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="syb-eyebrow syb-eyebrow-dot">Crossmint Agent Cards</span>
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                    uiConfig.crossmintLinked
                      ? "bg-[var(--syb-ok)]/12 text-[var(--syb-ok)]"
                      : "bg-[var(--syb-warn)]/12 text-[var(--syb-warn)]"
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      uiConfig.crossmintLinked ? "bg-[var(--syb-ok)]" : "bg-[var(--syb-warn)]"
                    }`}
                    aria-hidden="true"
                  />
                  {uiConfig.crossmintLinked ? uiConfig.crossmintEnv : "Not linked"}
                </span>
              </div>
              <h3 className="font-serif-display mt-1 text-xl font-medium">
                Saved cards &amp; VIC enrollment
              </h3>
            </div>
            {uiConfig.crossmintLinked && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void onRefreshCards()}
                  className="syb-btn-secondary !h-8 !px-2.5"
                  title="Refresh cards"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => setShowAddCard((v) => !v)}
                  className="syb-btn-primary !h-8 !px-3.5 !text-xs"
                >
                  <Plus className="h-3.5 w-3.5" />
                  {showAddCard ? "Close form" : "Add card"}
                </button>
              </div>
            )}
          </div>

          {!uiConfig.crossmintLinked ? (
            <div className="syb-sunken space-y-2 p-4 text-xs text-[var(--syb-ink-2)]">
              <p className="font-medium text-[var(--syb-ink)]">Connect Crossmint in Executor Accounts</p>
              <p className="text-[var(--syb-ink-3)]">
                Link the <code className="text-[var(--syb-ink-2)]">crossmint</code> app account in Executor
                with your <code className="text-[var(--syb-ink-2)]">clientApiKey</code>,{" "}
                <code className="text-[var(--syb-ink-2)]">jwtIssuer</code>,{" "}
                <code className="text-[var(--syb-ink-2)]">jwtKid</code>, and RS256{" "}
                <code className="text-[var(--syb-ink-2)]">jwtPrivateJwk</code>. The private key stays
                strictly inside Executor; only short-lived buyer JWTs reach the browser.
              </p>
            </div>
          ) : (
            <>
              {uiConfig.crossmintAuthError && (
                <div className="rounded-lg border border-[var(--syb-danger)]/40 bg-[var(--syb-danger)]/10 p-2.5 text-xs text-[var(--syb-danger)]">
                  JWT mint error: {uiConfig.crossmintAuthError}
                </div>
              )}

              {cardsResult && !cardsResult.ok && (
                <div className="syb-sunken p-3 text-xs text-[var(--syb-warn)]">
                  {cardsResult.code}: {cardsResult.detail}
                </div>
              )}

              <div className="space-y-2">
                {(cardsResult?.paymentMethods ?? []).map((pm) => (
                  <div
                    key={pm.paymentMethodId}
                    className="syb-sunken flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs"
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <CreditCard className="h-4 w-4 shrink-0 text-[var(--syb-gold)]" />
                      <div>
                        <p className="font-medium text-[var(--syb-ink)]">
                          {(pm.brand ?? pm.type ?? "Card").toUpperCase()}{" "}
                          <span className="font-mono-data">•••• {pm.last4 ?? "----"}</span>
                        </p>
                        <p className="font-mono-data text-[11px] text-[var(--syb-ink-3)]">
                          {pm.paymentMethodId}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="rounded-full border border-[var(--syb-hairline)] bg-[var(--syb-panel)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--syb-ink-2)]">
                        {pm.status ?? "Ready"}
                      </span>
                      {pm.pendingCvcRecollection && (
                        <button
                          type="button"
                          onClick={() => setRecollectPmId(pm.paymentMethodId)}
                          className="rounded-full bg-[var(--syb-warn)]/15 px-2.5 py-0.5 text-[11px] font-semibold text-[var(--syb-warn)]"
                        >
                          Recollect CVC
                        </button>
                      )}
                    </div>
                  </div>
                ))}
                {cardsResult?.ok && cardsResult.paymentMethods.length === 0 && (
                  <p className="syb-sunken p-3 text-xs text-[var(--syb-ink-3)]">
                    No saved cards yet for buyer <strong>{uiConfig.activeBuyerId}</strong>. Click Add card above.
                  </p>
                )}
              </div>

              {showAddCard && uiConfig.crossmintClientKey && uiConfig.crossmintBuyerJwt && (
                <div className="syb-raised space-y-3 p-4">
                  <p className="syb-eyebrow syb-eyebrow-dot">PCI-isolated Crossmint Card Vault</p>
                  <CrossmintSdkShell apiKey={uiConfig.crossmintClientKey}>
                    <CrossmintPaymentMethodManagement
                      key={uiConfig.activeBuyerId}
                      ref={pmRef}
                      jwt={uiConfig.crossmintBuyerJwt}
                      allowedModes={CROSSMINT_ALLOWED_MODES}
                      appearance={isDark ? MANDATE_CROSSMINT_APPEARANCE_DARK : MANDATE_CROSSMINT_APPEARANCE}
                      onReady={() => setPmReady(true)}
                      onChange={(ev) => setPmComplete(ev.complete)}
                      onPaymentMethodSelected={(pm: CrossmintPaymentMethod) => setNotice(`Selected payment method ${pm.paymentMethodId}`)}
                    />
                  </CrossmintSdkShell>
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
                    <span className="text-xs text-[var(--syb-ink-3)]">
                      {pmReady ? (pmComplete ? "Form complete" : "Enter card details in iframe") : "Loading Crossmint iframe…"}
                    </span>
                    <button type="button" disabled={busy || !pmReady} onClick={() => void handleSaveOrSelectCard()} className="syb-btn-primary !h-8 !px-4 !text-xs">
                      Save / use card
                    </button>
                  </div>
                </div>
              )}

              {recollectPmId && uiConfig.crossmintClientKey && uiConfig.crossmintBuyerJwt && (
                <div className="syb-raised space-y-2 p-4">
                  <div className="flex items-center justify-between">
                    <span className="flex items-center gap-1.5 text-xs font-medium text-[var(--syb-warn)]">
                      <ShieldAlert className="h-4 w-4" />
                      PCI CVC recollection ({recollectPmId})
                    </span>
                    <button
                      type="button"
                      onClick={() => setRecollectPmId(null)}
                      className="text-xs text-[var(--syb-ink-3)] hover:text-[var(--syb-ink)]"
                    >
                      Close
                    </button>
                  </div>
                  <CrossmintSdkShell apiKey={uiConfig.crossmintClientKey}>
                    <CrossmintCvcRecollection
                      jwt={uiConfig.crossmintBuyerJwt}
                      paymentMethodId={recollectPmId}
                      appearance={isDark ? MANDATE_CROSSMINT_APPEARANCE_DARK : MANDATE_CROSSMINT_APPEARANCE}
                      onComplete={() => {
                        setRecollectPmId(null);
                        setNotice("CVC recollected cleanly via Crossmint iframe.");
                        void onRefreshCards();
                      }}
                      onError={(err) => setNotice(`CVC recollection error: ${err.message}`)}
                    />
                  </CrossmintSdkShell>
                </div>
              )}
            </>
          )}
        </section>

        <AgentCardPanel
          uiConfig={uiConfig}
          agentcardWallet={agentcardWallet}
          agentcardCards={agentcardCards}
          busy={busy}
          onSetBusy={setBusy}
          onSetNotice={setNotice}
          onRefreshAgentCard={onRefreshAgentCard}
          onIssueVirtualCard={onIssueVirtualCard}
          onCloseVirtualCard={onCloseVirtualCard}
          onTestFundWallet={onTestFundWallet}
          onTestChargeCard={onTestChargeCard}
        />
      </div>
    </div>
  );
}
