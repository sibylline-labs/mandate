import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { Moon, PowerOff, ShieldCheck, Sun } from "lucide-react";
import { AuditTab } from "./audit-tab.js";
import { AuthorizeTab } from "./authorize-tab.js";
import { CardsTab } from "./cards-tab.js";
import { CheckoutTab } from "./checkout-tab.js";
import { useMandatePay } from "./use-mandate-pay.js";
import "./style.css";

if (typeof document !== "undefined" && !document.getElementById("syb-font-faces")) {
  const style = document.createElement("style");
  style.id = "syb-font-faces";
  style.textContent = `
    @font-face { font-family: "Playfair Display"; src: url("/fonts/playfair-display-latin.woff2") format("woff2"); font-weight: 400 900; font-style: normal; font-display: swap; }
    @font-face { font-family: "Playfair Display"; src: url("/fonts/playfair-display-latin-italic.woff2") format("woff2"); font-weight: 400 900; font-style: italic; font-display: swap; }
    @font-face { font-family: "DM Sans"; src: url("/fonts/dm-sans-latin.woff2") format("woff2"); font-weight: 100 1000; font-style: normal; font-display: swap; }
  `;
  document.head.appendChild(style);
}

type TabId = "authorize" | "cards" | "checkout" | "audit";
type UiMode = "light" | "dark";

function readInitialMode(): UiMode {
  try {
    return typeof localStorage !== "undefined" && localStorage.getItem("ui-mode") === "dark"
      ? "dark"
      : "light";
  } catch {
    return "light";
  }
}

if (typeof document !== "undefined") {
  document.documentElement.dataset.mode = readInitialMode();
}

function MandatePayApp() {
  const [tab, setTab] = useState<TabId>("authorize");
  const [uiMode, setUiMode] = useState<UiMode>(readInitialMode);
  const app = useMandatePay();

  useEffect(() => {
    document.documentElement.dataset.mode = uiMode;
    try {
      localStorage.setItem("ui-mode", uiMode);
    } catch {
      // ignore storage failure
    }
  }, [uiMode]);

  const activeRootsCount = (app.statusQ.data?.activeMandates ?? []).filter(
    (m) => !m.revokedAt && m.kind === "root",
  ).length;

  return (
    <div className="syb-paper-grid min-h-screen bg-[var(--syb-ground)] text-[var(--syb-ink)]">
      <header className="reg-teal z-30 lg:sticky lg:top-0 border-b border-[var(--syb-hairline)] bg-[var(--syb-ground)] text-[var(--syb-ink)]">
        <div className="mx-auto flex max-w-[82.5rem] flex-wrap items-center justify-between gap-x-2 gap-y-3 px-4 py-3 sm:gap-x-3 sm:px-6 lg:flex-nowrap">
          <div className="flex min-w-0 items-center gap-2 sm:gap-3">
            <img
              src="/brand/mandate-mark.svg"
              alt="Mandate Pay"
              className="h-7 w-7 shrink-0 rounded-lg"
            />
            <span className="hidden h-5 w-px shrink-0 sm:block bg-[var(--syb-hairline-strong)]" aria-hidden="true" />
            <div className="flex flex-col items-start gap-x-2.5 gap-y-1 whitespace-nowrap sm:flex-row sm:items-center">
              <h1 className="font-serif-display text-lg font-medium sm:text-xl tracking-tight text-[var(--syb-ink)]">
                Mandate Pay
              </h1>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--syb-hairline)] bg-[var(--syb-panel)] px-2 py-0.5 font-mono-data sm:px-2.5 text-[11px] text-[var(--syb-ink-2)]">
                <span className="h-1.5 w-1.5 rounded-full bg-[var(--syb-lime)]" aria-hidden="true" />
                {activeRootsCount} active root{activeRootsCount === 1 ? "" : "s"}
              </span>
            </div>

            <div className="hidden items-center gap-1.5 2xl:flex">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--syb-hairline)] bg-[var(--syb-panel)] px-2.5 py-0.5 text-xs font-medium text-[var(--syb-ink-2)]">
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    app.uiConfig.crossmintLinked ? "bg-[var(--syb-lime)]" : "border border-[var(--syb-ink-3)]"
                  }`}
                  aria-hidden="true"
                />
                Crossmint {app.uiConfig.crossmintLinked ? app.uiConfig.crossmintEnv : "Ready"}
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--syb-hairline)] bg-[var(--syb-panel)] px-2.5 py-0.5 text-xs font-medium text-[var(--syb-ink-2)]">
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    app.uiConfig.agentcardLinked ? "bg-[var(--syb-lime)]" : "border border-[var(--syb-ink-3)]"
                  }`}
                  aria-hidden="true"
                />
                AgentCard v2
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--syb-hairline)] bg-[var(--syb-panel)] px-2.5 py-0.5 text-xs font-medium text-[var(--syb-ink)]">
                <span className="h-1.5 w-1.5 rounded-full bg-[var(--syb-lime)]" aria-hidden="true" />
                WebAuthn ES256
              </span>
            </div>
          </div>

          <nav className="syb-sunken order-last grid w-full grid-cols-2 p-0.5 text-[13px] sm:flex sm:w-auto lg:order-none lg:ml-auto lg:shrink-0">
            {(
              [
                ["authorize", "Authorize"],
                ["cards", "Cards & Vault"],
                ["checkout", "Live Checkout"],
                ["audit", "Audit & Demo Lab"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                className={`rounded-lg px-3 py-2 font-medium sm:py-1.5 transition ${
                  tab === id
                    ? "bg-[var(--syb-panel)] text-[var(--syb-ink)] border-b-2 border-[var(--syb-lime)]"
                    : "text-[var(--syb-ink-2)] hover:text-[var(--syb-ink)]"
                }`}
              >
                {label}
              </button>
            ))}
          </nav>

          <div className="flex shrink-0 items-center gap-2 sm:gap-2.5">
            <button
              type="button"
              onClick={() => setUiMode((m) => (m === "light" ? "dark" : "light"))}
              className="inline-flex h-8 w-8 items-center justify-center rounded-full border border-[var(--syb-btn-line)] text-[var(--syb-ink-2)] transition hover:border-[var(--syb-rule)] hover:text-[var(--syb-ink)]"
              title={uiMode === "light" ? "Switch to dark register" : "Switch to warm paper register"}
              aria-label={uiMode === "light" ? "Switch to dark register" : "Switch to warm paper register"}
            >
              {uiMode === "light" ? <Moon className="h-3.5 w-3.5" /> : <Sun className="h-3.5 w-3.5" />}
            </button>

            <button
              type="button"
              disabled={app.revoking}
              onClick={() => void app.handleRevokeRoot()}
              className="syb-btn-danger !px-3 sm:!px-4"
              title="1-click cascading kill-switch: revoke active roots & cancel rail resources"
            >
              <PowerOff className="h-3.5 w-3.5" />
              Revoke root
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[82.5rem] space-y-6 px-4 py-5 sm:px-6 sm:py-7">
        {app.killBanner && (
          <div className="flex items-center justify-between gap-3 rounded-xl border border-[var(--syb-danger)]/40 bg-[var(--syb-danger)]/10 px-4 py-2.5 text-xs text-[var(--syb-danger)]">
            <span className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 shrink-0" />
              {app.killBanner}
            </span>
            <button
              type="button"
              onClick={() => app.setKillBanner(null)}
              className="text-xs font-medium underline underline-offset-4 hover:opacity-80"
            >
              Dismiss
            </button>
          </div>
        )}

        {app.statusQ.error && (
          <div className="rounded-xl border border-[var(--syb-danger)]/40 bg-[var(--syb-danger)]/10 px-4 py-2.5 text-xs text-[var(--syb-danger)]">
            App sync notice: {app.statusQ.error}
          </div>
        )}

        {tab === "authorize" && (
          <AuthorizeTab
            rpId={app.rpId}
            origin={app.origin}
            activeBuyerId={app.uiConfig.activeBuyerId}
            mandates={app.statusQ.data?.activeMandates ?? []}
            holderKeys={app.holderKeys}
            onSaveHolderKey={app.saveHolderKey}
            onStoreProof={app.storeProof}
            onRevokeRoot={(rootDigest) => app.handleRevokeRoot(rootDigest)}
          />
        )}

        {tab === "cards" && (
          <CardsTab
            isDark={uiMode === "dark"}
            uiConfig={app.uiConfig}
            cardsResult={app.cardsQ.data ?? null}
            agentcardWallet={app.acWalletQ.data ?? null}
            agentcardCards={app.acCardsQ.data ?? null}
            onSetBuyer={app.setBuyer}
            onRefreshCards={app.refreshCards}
            onRefreshAgentCard={app.refreshAgentCard}
            onIssueVirtualCard={app.issueVirtualCard}
            onCloseVirtualCard={app.closeVirtualCard}
            onTestFundWallet={app.testFundWallet}
            onTestChargeCard={app.testChargeCard}
          />
        )}

        {tab === "checkout" && (
          <CheckoutTab
            isDark={uiMode === "dark"}
            uiConfig={app.uiConfig}
            mandates={app.statusQ.data?.activeMandates ?? []}
            cardsResult={app.cardsQ.data ?? null}
            checkoutRuns={app.statusQ.data?.checkoutRuns ?? []}
            onStartCheckout={app.startCheckout}
            onPollCheckout={app.pollCheckout}
            onSubmitForm={app.submitCheckoutForm}
            onPayCheckout={app.payCheckout}
            onCancelCheckout={app.cancelCheckout}
          />
        )}

        {tab === "audit" && (
          <AuditTab
            topics={app.topicsQ.data ?? []}
            decisions={app.statusQ.data?.recentDecisions ?? []}
            onReadBrief={app.readBrief}
            onSimulateAttack={app.simulateAttack}
          />
        )}
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<MandatePayApp />);
