import { Play } from "lucide-react";
import type { Infer } from "apps";
import type { ActiveMandateRecord, CrossmintCardsResult } from "../schema.js";
import { formatMinor } from "./passkey.js";

type MandateDto = Infer<typeof ActiveMandateRecord>;
type CrossmintCardsDto = Infer<typeof CrossmintCardsResult>;

export function CheckoutStartForm({
  activeMandates,
  selectedMandate,
  effectiveMandateId,
  setSelectedMandateId,
  effectivePmId,
  setSelectedPmId,
  cardsResult,
  startUrl,
  setStartUrl,
  task,
  setTask,
  maxCostMajor,
  setMaxCostMajor,
  currency,
  setCurrency,
  busy,
  onStart,
  statusBanner,
}: {
  activeMandates: ReadonlyArray<MandateDto>;
  selectedMandate: MandateDto | undefined;
  effectiveMandateId: string;
  setSelectedMandateId: (id: string) => void;
  effectivePmId: string;
  setSelectedPmId: (id: string) => void;
  cardsResult: CrossmintCardsDto | null;
  startUrl: string;
  setStartUrl: (url: string) => void;
  task: string;
  setTask: (task: string) => void;
  maxCostMajor: string;
  setMaxCostMajor: (val: string) => void;
  currency: string;
  setCurrency: (val: string) => void;
  busy: boolean;
  onStart: () => void;
  statusBanner: { tone: "ok" | "err" | "info"; text: string } | null;
}) {
  return (
    <section className="syb-panel syb-lit p-4 sm:p-6 lg:col-span-5 space-y-4">
      <div>
        <p className="syb-eyebrow syb-eyebrow-dot">Pre-flight PaymentGate</p>
        <h2 className="font-serif-display mt-1 text-xl font-medium">Start agent checkout</h2>
      </div>

      <label className="block text-xs font-medium text-[var(--syb-ink-2)]">
        Active spend Mandate
        <select
          className="syb-input mt-1 w-full"
          value={effectiveMandateId}
          onChange={(e) => setSelectedMandateId(e.target.value)}
        >
          <option value="">Auto-select active Mandate ({activeMandates.length} available)</option>
          {activeMandates.map((m) => (
            <option key={m.id} value={m.id}>
              {m.label} · {formatMinor(m.maxCents - m.spentCents, m.currency)} left
            </option>
          ))}
        </select>
      </label>

      {selectedMandate && (
        <div className="syb-sunken p-3 space-y-1.5">
          <div className="flex justify-between text-[11px] font-mono-data text-[var(--syb-ink-2)]">
            <span>Spend meter</span>
            <span>
              {formatMinor(selectedMandate.spentCents, selectedMandate.currency)} /{" "}
              {formatMinor(selectedMandate.maxCents, selectedMandate.currency)}
            </span>
          </div>
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--syb-panel)]">
            <div
              className="h-full rounded-full bg-[var(--syb-gold)]"
              style={{
                width: `${Math.min(100, Math.round((selectedMandate.spentCents / Math.max(1, selectedMandate.maxCents)) * 100))}%`,
              }}
            />
          </div>
        </div>
      )}

      <label className="block text-xs font-medium text-[var(--syb-ink-2)]">
        Saved card
        <select
          className="syb-input mt-1 w-full"
          value={effectivePmId}
          onChange={(e) => setSelectedPmId(e.target.value)}
        >
          <option value="">
            {(cardsResult?.paymentMethods.length ?? 0) === 0 ? "No saved cards loaded" : "Pick a saved card"}
          </option>
          {(cardsResult?.paymentMethods ?? []).map((pm) => (
            <option key={pm.paymentMethodId} value={pm.paymentMethodId}>
              {(pm.brand ?? pm.type ?? "Card").toUpperCase()} •••• {pm.last4 ?? "----"}
            </option>
          ))}
        </select>
      </label>

      <label className="block text-xs font-medium text-[var(--syb-ink-2)]">
        Merchant start URL
        <input
          className="syb-input font-mono-data mt-1 w-full"
          value={startUrl}
          onChange={(e) => setStartUrl(e.target.value)}
        />
      </label>

      <label className="block text-xs font-medium text-[var(--syb-ink-2)]">
        Checkout task
        <textarea
          className="syb-input mt-1 h-20 w-full"
          value={task}
          onChange={(e) => setTask(e.target.value)}
        />
      </label>

      <div className="grid grid-cols-2 gap-3">
        <label className="block text-xs font-medium text-[var(--syb-ink-2)]">
          Max cost
          <input
            className="syb-input font-mono-data mt-1 w-full"
            value={maxCostMajor}
            onChange={(e) => setMaxCostMajor(e.target.value)}
          />
        </label>
        <label className="block text-xs font-medium text-[var(--syb-ink-2)]">
          Currency
          <select
            className="syb-input font-mono-data mt-1 w-full"
            value={currency}
            onChange={(e) => setCurrency(e.target.value)}
          >
            <option>GBP</option>
            <option>USD</option>
            <option>EUR</option>
            <option>CAD</option>
          </select>
        </label>
      </div>

      <button type="button" disabled={busy} onClick={onStart} className="syb-btn-primary w-full">
        <Play className="h-3.5 w-3.5" />
        Start Mandate-gated checkout
      </button>

      {statusBanner && (
        <div
          className={`rounded-lg border px-3 py-2 text-xs ${
            statusBanner.tone === "ok"
              ? "border-[var(--syb-ok)]/35 bg-[var(--syb-ok)]/10 text-[var(--syb-ok)]"
              : statusBanner.tone === "err"
                ? "border-[var(--syb-danger)]/35 bg-[var(--syb-danger)]/10 text-[var(--syb-danger)]"
                : "border-[var(--syb-gold)]/35 bg-[var(--syb-gold)]/10 text-[var(--syb-ink-2)]"
          }`}
        >
          {statusBanner.text}
        </div>
      )}
    </section>
  );
}
