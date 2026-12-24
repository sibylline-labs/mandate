import { Check } from "lucide-react";
import { AUTHORIZE_PRESETS } from "./authorize-presets.js";
import { canonicalJson, describeScopePlain, type BrowserRootRequest } from "./passkey.js";

export function AuthorizeFormBody({
  label,
  setLabel,
  maxUses,
  setMaxUses,
  ttlSeconds,
  setTtlSeconds,
  scopeInput,
  setScopeInput,
  scopesList,
  showRawBytes,
  setShowRawBytes,
  previewRequest,
}: {
  label: string;
  setLabel: (val: string) => void;
  maxUses: string;
  setMaxUses: (val: string) => void;
  ttlSeconds: string;
  setTtlSeconds: (val: string) => void;
  scopeInput: string;
  setScopeInput: (val: string) => void;
  scopesList: ReadonlyArray<string>;
  showRawBytes: boolean;
  setShowRawBytes: (fn: (prev: boolean) => boolean) => void;
  previewRequest: BrowserRootRequest;
}) {
  return (
    <>
      <div>
        <p className="syb-eyebrow mb-2">One-click presets</p>
        <div className="grid gap-2.5 sm:grid-cols-3">
          {AUTHORIZE_PRESETS.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => {
                setLabel(p.label);
                setScopeInput(p.scopes.join("\n"));
                setMaxUses(p.maxUses);
                setTtlSeconds(p.ttlSeconds);
              }}
              className="syb-sunken group px-3.5 py-2.5 text-left transition hover:border-[var(--syb-gold)]"
            >
              <div className="flex items-center justify-between gap-1">
                <span className="text-xs font-medium text-[var(--syb-ink)] group-hover:text-[var(--syb-gold)]">
                  {p.name}
                </span>
              </div>
              <span className="font-mono-data mt-1 inline-block text-[11px] text-[var(--syb-ink-3)]">
                {p.badge}
              </span>
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-12">
        <label className="block text-xs font-medium text-[var(--syb-ink-2)] col-span-2 sm:col-span-6">
          Label
          <input
            className="syb-input mt-1 w-full"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="London Travel + GBP 20"
          />
        </label>
        <label className="block text-xs font-medium text-[var(--syb-ink-2)] sm:col-span-3">
          Max uses
          <input
            className="syb-input font-mono-data mt-1 w-full"
            value={maxUses}
            onChange={(e) => setMaxUses(e.target.value)}
          />
        </label>
        <label className="block text-xs font-medium text-[var(--syb-ink-2)] sm:col-span-3">
          TTL (seconds)
          <input
            className="syb-input font-mono-data mt-1 w-full"
            value={ttlSeconds}
            onChange={(e) => setTtlSeconds(e.target.value)}
          />
        </label>
      </div>

      <label className="block text-xs font-medium text-[var(--syb-ink-2)]">
        Canonical scopes (one per line)
        <textarea
          className="syb-input font-mono-data mt-1 h-32 w-full sm:h-24 leading-relaxed"
          value={scopeInput}
          onChange={(e) => setScopeInput(e.target.value)}
        />
      </label>

      <div className="syb-sunken space-y-2 p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="syb-eyebrow text-[var(--syb-gold)]">
            What you sign is what you see
          </span>
          <button
            type="button"
            onClick={() => setShowRawBytes((v) => !v)}
            className="text-xs text-[var(--syb-ink-3)] underline-offset-4 hover:text-[var(--syb-ink)] hover:underline"
          >
            {showRawBytes ? "Hide canonical bytes" : "Show canonical bytes"}
          </button>
        </div>
        <ul className="space-y-1.5">
          {scopesList.map((s, idx) => (
            <li key={`${s}-${idx}`} className="flex items-start gap-2 text-xs">
              <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--syb-ok)]" />
              <div className="min-w-0">
                <p className="text-[var(--syb-ink)]">{describeScopePlain(s)}</p>
                <p className="font-mono-data text-[11px] text-[var(--syb-ink-3)]">{s}</p>
              </div>
            </li>
          ))}
        </ul>
        {showRawBytes && (
          <pre className="mt-2 whitespace-pre-wrap break-all rounded-lg border border-[var(--syb-hairline)] bg-[var(--syb-panel)] p-2.5 text-[11px] text-[var(--syb-ink-2)]">
            {canonicalJson(previewRequest)}
          </pre>
        )}
      </div>
    </>
  );
}
