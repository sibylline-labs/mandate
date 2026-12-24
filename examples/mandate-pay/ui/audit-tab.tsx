import { useState } from "react";
import { BookOpen, Lock, ShieldAlert, ShieldCheck, Zap } from "lucide-react";
import type { Infer } from "apps";
import type {
  AuditDecisionRecord,
  BriefReadResult,
  BriefTopicSummary,
  SimulateAttackResult,
} from "../schema.js";
import { formatMinor } from "./passkey.js";

type AuditDto = Infer<typeof AuditDecisionRecord>;
type TopicDto = Infer<typeof BriefTopicSummary>;
type BriefReadDto = Infer<typeof BriefReadResult>;
type AttackDto = Infer<typeof SimulateAttackResult>;

export function AuditTab({
  topics,
  decisions,
  onReadBrief,
  onSimulateAttack,
}: {
  topics: ReadonlyArray<TopicDto>;
  decisions: ReadonlyArray<AuditDto>;
  onReadBrief: (topic: string) => Promise<BriefReadDto>;
  onSimulateAttack: () => Promise<AttackDto>;
}) {
  const [busy, setBusy] = useState(false);
  const [briefOutcome, setBriefOutcome] = useState<BriefReadDto | null>(null);
  const [attackResult, setAttackResult] = useState<AttackDto | null>(null);

  async function handleReadTopic(topicId: string) {
    setBusy(true);
    try {
      const res = await onReadBrief(topicId);
      setBriefOutcome(res);
    } finally {
      setBusy(false);
    }
  }

  async function handleAttackSuite() {
    setBusy(true);
    try {
      const res = await onSimulateAttack();
      setAttackResult(res);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="grid gap-5 lg:grid-cols-12">
        <section className="syb-panel syb-lit p-4 sm:p-6 lg:col-span-6 space-y-4">
          <div>
            <p className="syb-eyebrow syb-eyebrow-dot">Compound brief:read Gate</p>
            <h2 className="font-serif-display mt-1 text-xl font-medium">
              Topic-scoped brief records
            </h2>
            <p className="mt-1 text-xs text-[var(--syb-ink-3)]">
              A Travel Mandate opens <code className="text-[var(--syb-ink-2)]">travel-london-dec</code> while
              refusing <code className="text-[var(--syb-ink-2)]">payroll-q4</code> and{" "}
              <code className="text-[var(--syb-ink-2)]">board-deck</code>.
            </p>
          </div>

          <div className="space-y-2.5">
            {topics.map((t) => (
              <div
                key={t.id}
                className="syb-sunken flex items-center justify-between gap-3 px-3.5 sm:gap-4 py-2.5 text-xs"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                        t.classification === "travel"
                          ? "bg-[var(--syb-ok)]/12 text-[var(--syb-ok)]"
                          : "bg-[var(--syb-danger)]/12 text-[var(--syb-danger)]"
                      }`}
                    >
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          t.classification === "travel" ? "bg-[var(--syb-ok)]" : "bg-[var(--syb-danger)]"
                        }`}
                        aria-hidden="true"
                      />
                      {t.classification}
                    </span>
                    <span className="font-medium text-[var(--syb-ink)]">{t.title}</span>
                  </div>
                  <p className="font-mono-data mt-0.5 text-[11px] text-[var(--syb-ink-3)]">{t.topic}</p>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleReadTopic(t.id)}
                  className="syb-btn-secondary shrink-0 !h-7 !px-3 !text-xs"
                >
                  {t.classification === "travel" ? (
                    <BookOpen className="h-3 w-3 text-[var(--syb-gold)]" />
                  ) : (
                    <Lock className="h-3 w-3 text-[var(--syb-danger)]" />
                  )}
                  Read brief
                </button>
              </div>
            ))}
          </div>

          {briefOutcome && (
            <div
              className={`rounded-lg border p-3.5 text-xs space-y-1.5 ${
                briefOutcome.ok
                  ? "border-[var(--syb-ok)]/35 bg-[var(--syb-ok)]/8"
                  : "border-[var(--syb-danger)]/35 bg-[var(--syb-danger)]/8"
              }`}
            >
              <div className="flex items-center justify-between gap-3">
                <span
                  className={`font-semibold text-xs ${
                    briefOutcome.ok ? "text-[var(--syb-ok)]" : "text-[var(--syb-danger)]"
                  }`}
                >
                  {briefOutcome.ok ? "Allowed" : `Blocked · ${briefOutcome.code ?? "denied"}`}
                </span>
                <span className="font-mono-data text-[11px] text-[var(--syb-ink-3)]">
                  {briefOutcome.upstreamCalls} upstream calls
                </span>
              </div>
              {briefOutcome.ok && briefOutcome.record ? (
                <p className="leading-relaxed text-[var(--syb-ink)]">{briefOutcome.record.body}</p>
              ) : (
                <p className="text-[var(--syb-ink-2)]">{briefOutcome.detail}</p>
              )}
            </div>
          )}
        </section>

        <section className="syb-panel p-4 sm:p-6 lg:col-span-6 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <p className="syb-eyebrow syb-eyebrow-dot">Live Gate Verification</p>
              <h2 className="font-serif-display mt-1 text-xl font-medium">
                1-Click Enforcement Proof Lab
              </h2>
              <p className="mt-1 text-xs text-[var(--syb-ink-3)]">
                Runs 4 live cryptographic attacks through real <code className="text-[var(--syb-ink-2)]">verifyOfflineProof</code>,{" "}
                <code className="text-[var(--syb-ink-2)]">attenuateOfflineProof</code>, and{" "}
                <code className="text-[var(--syb-ink-2)]">PaymentGate</code>.
              </p>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleAttackSuite()}
              className="syb-btn-primary shrink-0 !h-8 !px-4 !text-xs"
            >
              <Zap className="h-3.5 w-3.5" />
              Run proof suite
            </button>
          </div>

          {attackResult ? (
            <div className="space-y-2">
              {attackResult.cases.map((c) => (
                <div
                  key={c.name}
                  className="syb-sunken flex flex-col justify-between gap-2 px-3.5 sm:flex-row sm:items-start sm:gap-4 py-2.5 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <p className="font-medium text-[var(--syb-ink)]">{c.name}</p>
                    <p className="font-mono-data mt-0.5 text-[11px] text-[var(--syb-ink-3)]">{c.detail}</p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2 whitespace-nowrap pt-0.5">
                    <span className="font-mono-data rounded-full border border-[var(--syb-hairline)] bg-[var(--syb-panel)] px-2.5 py-0.5 text-[11px] text-[var(--syb-ink-2)]">
                      {c.upstreamCalls} upstream calls
                    </span>
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                        c.blocked
                          ? "bg-[var(--syb-ok)]/12 text-[var(--syb-ok)]"
                          : "bg-[var(--syb-danger)]/12 text-[var(--syb-danger)]"
                      }`}
                    >
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          c.blocked ? "bg-[var(--syb-ok)]" : "bg-[var(--syb-danger)]"
                        }`}
                        aria-hidden="true"
                      />
                      {c.code}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="syb-sunken p-4 text-xs text-[var(--syb-ink-3)]">
              Click <strong className="font-medium text-[var(--syb-ink-2)]">Run proof suite</strong> to verify cap widening, cross-topic brief reads,
              1-byte signature tampering, and cumulative over-cap draws are all blocked at{" "}
              <code className="text-[var(--syb-ink-2)]">0 upstream calls</code>.
            </div>
          )}
        </section>
      </div>

      <section className="syb-panel p-4 sm:p-6 space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <p className="syb-eyebrow">Durable telemetry</p>
            <h3 className="font-serif-display mt-1 text-xl font-medium">
              Live SQLite audit trail ({decisions.length})
            </h3>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="block w-full text-left text-xs lg:table">
            <thead className="hidden lg:table-header-group">
              <tr className="border-b border-[var(--syb-hairline-strong)] text-xs font-medium text-[var(--syb-ink-3)]">
                <th className="py-2.5 pr-3 font-medium">Time</th>
                <th className="py-2.5 pr-3 font-medium">Tool</th>
                <th className="py-2.5 pr-3 font-medium">Outcome</th>
                <th className="py-2.5 pr-3 font-medium">Amount</th>
                <th className="py-2.5 pr-3 font-medium">Upstream</th>
                <th className="py-2.5 font-medium">Scope &amp; reason</th>
              </tr>
            </thead>
            <tbody className="block divide-y lg:table-row-group divide-[var(--syb-hairline)]">
              {decisions.map((d) => (
                <tr key={d.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5 lg:table-row">
                  <td className="font-mono-data whitespace-nowrap lg:py-2.5 lg:pr-3 text-[11px] text-[var(--syb-ink-3)]">
                    {new Date(d.ts * 1000).toLocaleTimeString()}
                  </td>
                  <td className="font-mono-data whitespace-nowrap lg:py-2.5 lg:pr-3 text-[var(--syb-ink)]">
                    {d.toolName}
                  </td>
                  <td className="whitespace-nowrap lg:py-2.5 lg:pr-3">
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                        d.outcome === "allowed"
                          ? "bg-[var(--syb-ok)]/12 text-[var(--syb-ok)]"
                          : d.outcome === "revoked"
                            ? "bg-[var(--syb-warn)]/12 text-[var(--syb-warn)]"
                            : "bg-[var(--syb-danger)]/12 text-[var(--syb-danger)]"
                      }`}
                    >
                      {d.outcome === "allowed" ? (
                        <ShieldCheck className="h-3 w-3" />
                      ) : (
                        <ShieldAlert className="h-3 w-3" />
                      )}
                      {d.outcome}
                      {d.code ? ` · ${d.code}` : ""}
                    </span>
                  </td>
                  <td className="font-mono-data whitespace-nowrap lg:py-2.5 lg:pr-3 text-[var(--syb-ink-2)]">
                    {d.amountCents !== undefined ? formatMinor(d.amountCents, d.currency ?? "GBP") : "—"}
                  </td>
                  <td className="whitespace-nowrap lg:py-2.5 lg:pr-3">
                    <span className="font-mono-data rounded-full border border-[var(--syb-hairline)] bg-[var(--syb-sunken)] px-2 py-0.5 text-[11px] text-[var(--syb-ink-2)]">
                      {d.upstreamCalls} upstream calls
                    </span>
                  </td>
                  <td className="w-full text-[var(--syb-ink-2)] lg:w-auto lg:py-2.5">
                    <div>{d.reason}</div>
                    <div className="font-mono-data text-[11px] text-[var(--syb-ink-3)]">{d.scope}</div>
                  </td>
                </tr>
              ))}
              {decisions.length === 0 && (
                <tr className="block lg:table-row">
                  <td colSpan={6} className="block py-4 text-center lg:table-cell text-[var(--syb-ink-3)]">
                    No enforcement decisions logged yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
