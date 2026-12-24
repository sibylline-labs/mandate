import { useState } from "react";
import { RefreshCw, Wallet } from "lucide-react";
import type { Infer } from "apps";
import type { AgentCardResult, UiConfigResult } from "../schema.js";
import { formatMinor } from "./passkey.js";

type UiConfigDto = Infer<typeof UiConfigResult>;
type AgentCardResultDto = Infer<typeof AgentCardResult>;

export function AgentCardPanel({
  uiConfig,
  agentcardWallet,
  agentcardCards,
  busy,
  onSetBusy,
  onSetNotice,
  onRefreshAgentCard,
  onIssueVirtualCard,
  onCloseVirtualCard,
  onTestFundWallet,
  onTestChargeCard,
}: {
  uiConfig: UiConfigDto;
  agentcardWallet: AgentCardResultDto | null;
  agentcardCards: AgentCardResultDto | null;
  busy: boolean;
  onSetBusy: (next: boolean) => void;
  onSetNotice: (msg: string | null) => void;
  onRefreshAgentCard: () => Promise<void>;
  onIssueVirtualCard: (amountCents: number, currency: string) => Promise<AgentCardResultDto>;
  onCloseVirtualCard: (cardId: string) => Promise<AgentCardResultDto>;
  onTestFundWallet: (amountCents: number) => Promise<AgentCardResultDto>;
  onTestChargeCard: (cardId: string, amountCents: number) => Promise<AgentCardResultDto>;
}) {
  const [vcAmount, setVcAmount] = useState("25.00");

  async function handleIssueVirtualCard() {
    const cents = Math.round(Number(vcAmount) * 100);
    if (!Number.isFinite(cents) || cents < 100) {
      onSetNotice("Enter a valid virtual card amount (at least $1.00).");
      return;
    }
    onSetBusy(true);
    try {
      const res = await onIssueVirtualCard(cents, "USD");
      onSetNotice(
        res.ok
          ? "Issued Mandate-gated AgentCard virtual card."
          : `${res.code ?? "blocked"}: ${res.detail ?? "Card issuance refused"}`,
      );
      await onRefreshAgentCard();
    } finally {
      onSetBusy(false);
    }
  }

  const acWalletData = agentcardWallet?.ok ? (agentcardWallet.data as Record<string, unknown>) : null;
  const acCardsList =
    agentcardCards?.ok && Array.isArray((agentcardCards.data as { cards?: unknown })?.cards)
      ? ((agentcardCards.data as { cards: Array<Record<string, unknown>> }).cards)
      : [];

  return (
    <section className="syb-panel p-4 sm:p-6 space-y-4">
      <div className="flex items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="syb-eyebrow syb-eyebrow-dot">AgentCard /api/v2</span>
            <span
              className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                uiConfig.agentcardLinked
                  ? "bg-[var(--syb-ok)]/12 text-[var(--syb-ok)]"
                  : "bg-[var(--syb-sunken)] text-[var(--syb-ink-3)]"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  uiConfig.agentcardLinked ? "bg-[var(--syb-ok)]" : "border border-[var(--syb-ink-3)]"
                }`}
                aria-hidden="true"
              />
              {uiConfig.agentcardLinked ? "Linked" : "Ready for setup"}
            </span>
          </div>
          <h3 className="font-serif-display mt-1 text-xl font-medium">
            Virtual cards &amp; company wallet
          </h3>
        </div>
        {uiConfig.agentcardLinked && (
          <button
            type="button"
            onClick={() => void onRefreshAgentCard()}
            className="syb-btn-secondary !h-8 !px-2.5"
            title="Refresh AgentCard"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
        )}
      </div>

      {!uiConfig.agentcardLinked ? (
        <div className="syb-sunken space-y-2 p-4 text-xs text-[var(--syb-ink-2)]">
          <p className="font-medium text-[var(--syb-ink)]">Connect AgentCard OAuth2 in Executor Accounts</p>
          <p className="text-[var(--syb-ink-3)]">
            Link <code className="text-[var(--syb-ink-2)]">agentcard</code> with{" "}
            <code className="text-[var(--syb-ink-2)]">clientId</code>,{" "}
            <code className="text-[var(--syb-ink-2)]">clientSecret</code> (<code className="text-[var(--syb-ink-2)]">acs_…</code>),
            and <code className="text-[var(--syb-ink-2)]">userId</code>. Health-checks live against{" "}
            <code className="text-[var(--syb-ink-2)]">GET /api/v2</code> and gates every{" "}
            <code className="text-[var(--syb-ink-2)]">POST /api/v2/cards</code> issuance with Mandate.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          <div className="syb-sunken flex flex-wrap items-center justify-between gap-3 p-3.5 text-xs">
            <div className="flex items-center gap-2.5">
              <Wallet className="h-4 w-4 text-[var(--syb-gold)]" />
              <div>
                <p className="text-xs text-[var(--syb-ink-3)]">Company wallet available</p>
                <p className="font-mono-data text-sm font-semibold text-[var(--syb-ink)]">
                  {acWalletData ? formatMinor(Number(acWalletData.availableCents ?? 0), "USD") : "—"}
                </p>
              </div>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void onTestFundWallet(10_000)}
              className="syb-btn-secondary !h-7 !px-3 !text-xs"
            >
              +$100 sandbox fund
            </button>
          </div>

          <div className="flex flex-wrap items-end gap-2">
            <label className="flex-1 text-xs font-medium text-[var(--syb-ink-2)]">
              Issue virtual card limit (USD)
              <input
                className="syb-input font-mono-data mt-1 w-full"
                value={vcAmount}
                onChange={(e) => setVcAmount(e.target.value)}
              />
            </label>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleIssueVirtualCard()}
              className="syb-btn-primary !h-9 !px-4 !text-xs"
            >
              Issue Mandate-gated card
            </button>
          </div>

          <div className="space-y-2">
            {acCardsList.map((card) => {
              const id = String(card.id ?? "");
              const last4 = String(card.last4 ?? "----");
              const status = String(card.status ?? "unknown");
              const limit = Number(card.spendLimitCents ?? 0);
              return (
                <div
                  key={id}
                  className="syb-sunken flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                >
                  <div>
                    <p className="font-medium text-[var(--syb-ink)]">
                      Virtual card <span className="font-mono-data">•••• {last4}</span>
                    </p>
                    <p className="font-mono-data text-[11px] text-[var(--syb-ink-3)]">
                      {id} · cap {formatMinor(limit, "USD")} · {status}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    {status !== "closed" && (
                      <>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void onTestChargeCard(id, 500)}
                          className="syb-btn-secondary !h-7 !px-2.5 !text-xs"
                        >
                          Test $5
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void onCloseVirtualCard(id)}
                          className="text-xs font-medium text-[var(--syb-danger)] hover:underline"
                        >
                          Close
                        </button>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
            {acCardsList.length === 0 && (
              <p className="syb-sunken p-3 text-xs text-[var(--syb-ink-3)]">
                No virtual cards issued yet. Sign an AgentCard Mandate and click Issue above.
              </p>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
