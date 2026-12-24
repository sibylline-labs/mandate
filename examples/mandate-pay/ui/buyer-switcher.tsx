import { UserCheck } from "lucide-react";

const BUYER_PRESETS = ["buyer-1", "buyer-2"] as const;

export function BuyerSwitcher({
  activeBuyerId,
  buyerDraft,
  setBuyerDraft,
  busy,
  onApplyBuyer,
}: {
  activeBuyerId: string;
  buyerDraft: string;
  setBuyerDraft: (next: string) => void;
  busy: boolean;
  onApplyBuyer: (next: string) => Promise<void>;
}) {
  return (
    <section className="syb-panel syb-lit flex flex-wrap items-center justify-between gap-4 p-4 sm:p-5">
      <div className="flex min-w-0 items-center gap-3">
        <div className="syb-sunken flex h-9 w-9 shrink-0 items-center justify-center text-[var(--syb-gold)]">
          <UserCheck className="h-4 w-4" />
        </div>
        <div>
          <p className="text-xs font-medium text-[var(--syb-ink)]">Isolated buyer wallet handle</p>
          <p className="text-xs text-[var(--syb-ink-3)]">
            Crossmint buyer JWTs (<code className="text-[11px]">sub</code>) and stored Mandates isolate cleanly per buyer.
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {BUYER_PRESETS.map((preset) => (
          <button
            key={preset}
            type="button"
            disabled={busy}
            onClick={() => void onApplyBuyer(preset)}
            className={`rounded-full px-3 py-1 text-xs font-semibold transition ${
              activeBuyerId === preset
                ? "bg-[var(--syb-btn)] text-[var(--syb-btn-ink)] border border-[var(--syb-btn-border)]"
                : "syb-sunken text-[var(--syb-ink-2)] hover:border-[var(--syb-gold)]"
            }`}
          >
            {preset}
          </button>
        ))}
        <input
          className="syb-input font-mono-data w-32 text-xs"
          value={buyerDraft}
          onChange={(e) => setBuyerDraft(e.target.value)}
          placeholder="custom buyer"
        />
        <button
          type="button"
          disabled={busy || !buyerDraft.trim()}
          onClick={() => void onApplyBuyer(buyerDraft.trim())}
          className="syb-btn-secondary !h-8 !px-3.5 !text-xs"
        >
          Switch
        </button>
      </div>
    </section>
  );
}
