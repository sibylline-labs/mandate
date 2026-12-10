import type { Infer } from "apps";
import type { CheckoutRunRecord } from "../schema.js";
import { formatMinor } from "./passkey.js";

type CheckoutRunDto = Infer<typeof CheckoutRunRecord>;

export function CheckoutRunsPanel({
  messages,
  checkoutRuns,
  onSelectRun,
}: {
  messages: ReadonlyArray<Record<string, unknown>>;
  checkoutRuns: ReadonlyArray<CheckoutRunDto>;
  onSelectRun: (runId: string) => void;
}) {
  return (
    <>
      <div className="syb-sunken p-3.5 space-y-1.5">
        <p className="syb-eyebrow">Agent messages ({messages.length})</p>
        <div className="max-h-48 overflow-y-auto space-y-1 text-xs font-mono-data text-[var(--syb-ink-2)]">
          {messages.length === 0 ? (
            <p className="text-[var(--syb-ink-3)]">No messages polled yet.</p>
          ) : (
            messages.map((m, idx) => (
              <div key={String(m.id ?? idx)} className="border-b border-[var(--syb-hairline)] pb-1">
                <span className="text-[var(--syb-gold)]">{String(m.role ?? "agent")}</span>:{" "}
                {JSON.stringify(m.parts ?? m)}
              </div>
            ))
          )}
        </div>
      </div>

      <div className="space-y-2">
        <p className="syb-eyebrow">Recent rail runs ({checkoutRuns.length})</p>
        {checkoutRuns.slice(0, 6).map((r) => (
          <div
            key={r.runId}
            onClick={() => onSelectRun(r.runId)}
            className="syb-sunken flex cursor-pointer flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs transition hover:border-[var(--syb-gold)]"
          >
            <div>
              <span className="font-mono-data text-[var(--syb-ink)]">{r.runId}</span>
              <span className="ml-2 text-xs text-[var(--syb-ink-3)]">{r.rail}</span>
            </div>
            <div className="flex items-center gap-2 font-mono-data text-[11px]">
              <span>{formatMinor(r.maxCents, r.currency)}</span>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 font-sans text-[11px] font-medium ${
                  r.status === "cancelled" || r.status === "closed"
                    ? "bg-[var(--syb-danger)]/12 text-[var(--syb-danger)]"
                    : "bg-[var(--syb-ok)]/12 text-[var(--syb-ok)]"
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    r.status === "cancelled" || r.status === "closed"
                      ? "bg-[var(--syb-danger)]"
                      : "bg-[var(--syb-ok)]"
                  }`}
                  aria-hidden="true"
                />
                {r.status}
              </span>
            </div>
          </div>
        ))}
      </div>
    </>
  );
}
