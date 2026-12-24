import { GitBranch, ShieldAlert, ShieldCheck } from "lucide-react";
import type { Infer } from "apps";
import type { ActiveMandateRecord } from "../schema.js";
import { describeScopePlain, formatMinor, type EphemeralHolderKey } from "./passkey.js";

type MandateDto = Infer<typeof ActiveMandateRecord>;

export function ActiveMandatesList({
  mandates,
  holderKeys,
  busy,
  onAttenuateChild,
  onRevokeRoot,
}: {
  mandates: ReadonlyArray<MandateDto>;
  holderKeys: Map<string, EphemeralHolderKey>;
  busy: boolean;
  onAttenuateChild: (root: MandateDto, targetScope: string, childLabel: string) => Promise<void>;
  onRevokeRoot: (rootDigest: string) => Promise<void>;
}) {
  return (
    <section className="syb-panel p-4 sm:p-6 lg:col-span-5 space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <p className="syb-eyebrow syb-eyebrow-dot">SQLite vault</p>
          <h3 className="font-serif-display mt-1 text-xl font-medium">
            Active Mandates ({mandates.length})
          </h3>
        </div>
      </div>

      <div className="space-y-3 lg:max-h-[640px] lg:overflow-y-auto lg:pr-0.5">
        {mandates.length === 0 && (
          <div className="syb-sunken p-4 text-xs text-[var(--syb-ink-3)]">
            No Mandates stored yet. Pick a preset and tap Authorize to sign your first root.
          </div>
        )}
        {mandates.map((m) => {
          const isRevoked = m.revokedAt !== undefined;
          const hasBriefScope = m.scopes.some((s) => s.includes("brief:read"));
          const hasSpendScope = m.scopes.some((s) => s.includes("payments:spend"));
          const canAttenuate = !isRevoked && m.kind === "root" && holderKeys.has(m.rootDigest);
          const pct =
            m.maxCents > 0 ? Math.min(100, Math.round((m.spentCents / m.maxCents) * 100)) : 0;
          const briefScope = m.scopes.find((s) => s.includes("brief:read"));
          const spendScope = m.scopes.find((s) => s.includes("payments:spend"));

          return (
            <div
              key={m.id}
              className={`syb-sunken p-3.5 space-y-2.5 ${
                isRevoked ? "opacity-65 border-[var(--syb-danger)]/35" : ""
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                        isRevoked
                          ? "bg-[var(--syb-danger)]/12 text-[var(--syb-danger)]"
                          : m.kind === "root"
                            ? "bg-[var(--syb-gold)]/12 text-[var(--syb-gold)]"
                            : "bg-[var(--syb-ok)]/12 text-[var(--syb-ok)]"
                      }`}
                    >
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          isRevoked
                            ? "bg-[var(--syb-danger)]"
                            : m.kind === "root"
                              ? "bg-[var(--syb-lime)]"
                              : "bg-[var(--syb-ok)]"
                        }`}
                        aria-hidden="true"
                      />
                      {isRevoked ? "Revoked" : m.kind === "root" ? "Root" : "Child"}
                    </span>
                    <span className="text-xs font-medium text-[var(--syb-ink)]">{m.label}</span>
                  </div>
                  <p className="font-mono-data mt-1 text-[11px] text-[var(--syb-ink-3)]">
                    root:{m.rootDigest.slice(0, 12)}… · chain:{m.chainDigest.slice(0, 10)}… · buyer:{m.buyerId}
                  </p>
                </div>

                {!isRevoked && (
                  <button
                    type="button"
                    onClick={() => void onRevokeRoot(m.rootDigest)}
                    className="shrink-0 py-1 text-xs font-medium text-[var(--syb-danger)] hover:underline"
                  >
                    Revoke
                  </button>
                )}
              </div>

              <div className="space-y-1">
                {m.scopes.map((s) => (
                  <div key={s} className="text-xs text-[var(--syb-ink-2)]">
                    • {describeScopePlain(s)}
                  </div>
                ))}
              </div>

              {m.maxCents > 0 && (
                <div className="space-y-1">
                  <div className="flex justify-between text-[11px] font-mono-data text-[var(--syb-ink-3)]">
                    <span>
                      Spent {formatMinor(m.spentCents, m.currency)} / {formatMinor(m.maxCents, m.currency)}
                    </span>
                    <span>
                      Uses {m.usesCount}/{m.maxUses}
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--syb-panel)]">
                    <div
                      className="h-full rounded-full bg-[var(--syb-gold)] transition-all"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              )}

              {canAttenuate && hasBriefScope && hasSpendScope && briefScope && spendScope && (
                <div className="flex flex-wrap gap-2 pt-2 border-t border-[var(--syb-hairline)]">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      void onAttenuateChild(m, briefScope, "Child A · Brief Read Only")
                    }
                    className="syb-btn-secondary !h-7 !px-3 !text-xs"
                  >
                    <GitBranch className="h-3 w-3 text-[var(--syb-gold)]" />
                    Child A: Brief only
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      void onAttenuateChild(m, spendScope, "Child B · Spend Only")
                    }
                    className="syb-btn-secondary !h-7 !px-3 !text-xs"
                  >
                    <GitBranch className="h-3 w-3 text-[var(--syb-ok)]" />
                    Child B: Spend only
                  </button>
                </div>
              )}

              {isRevoked ? (
                <div className="flex items-center gap-1.5 text-xs text-[var(--syb-danger)]">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Cascade-revoked at {new Date((m.revokedAt ?? 0) * 1000).toLocaleTimeString()}
                </div>
              ) : (
                <div className="flex items-center gap-1.5 text-xs text-[var(--syb-ok)]">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Active ES256 proof ready
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
