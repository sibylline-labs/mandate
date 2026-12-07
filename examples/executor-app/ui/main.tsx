import { StrictMode, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import { array } from "apps";
import { createAppClient, queryReference } from "apps/client";
import { useAppQuery } from "apps/react";
import type { listMerges, listRefunds, recentMandateDecisions } from "../index.js";
import { DecisionRecord, MergeRecord, RefundRecord } from "../schema.js";
import { DemoPlaygroundPanel, InspectVerifyPanel } from "./panels.js";
import {
  attenuateProofInBrowser,
  canonicalJson,
  generateEphemeralHolderKey,
  signWithBrowserPasskey,
  type BrowserRootRequest,
  type EphemeralHolderKey,
} from "./passkey.js";
import "./style.css";

function MandateApp() {
  const client = useMemo(() => createAppClient(), []);
  useEffect(() => () => { void client.dispose(); }, [client]);

  const decisionsAtom = useMemo(
    () => client.queryAtom(queryReference<typeof recentMandateDecisions>("mandate.recentDecisions"), { limit: 25 }, array(DecisionRecord)),
    [client],
  );
  const refundsAtom = useMemo(
    () => client.queryAtom(queryReference<typeof listRefunds>("refunds.list"), { limit: 15 }, array(RefundRecord)),
    [client],
  );
  const mergesAtom = useMemo(
    () => client.queryAtom(queryReference<typeof listMerges>("github.listMerges"), { limit: 15 }, array(MergeRecord)),
    [client],
  );

  const decisions = useAppQuery(decisionsAtom);
  const refunds = useAppQuery(refundsAtom);
  const merges = useAppQuery(mergesAtom);

  const [tab, setTab] = useState<"activity" | "sign" | "inspect" | "demo">("activity");
  const [scopeInput, setScopeInput] = useState("mandate:refund:issue?amount_cents=5000&currencies=EUR,USD");
  const [maxUses, setMaxUses] = useState("5");
  const [ttlSeconds, setTtlSeconds] = useState("3600");
  const [rpId, setRpId] = useState(() => (typeof location !== "undefined" ? location.hostname : "localhost"));
  const [holderKey, setHolderKey] = useState<EphemeralHolderKey | null>(null);
  const [signedProof, setSignedProof] = useState<string>("");
  const [childScope, setChildScope] = useState("mandate:refund:issue?amount_cents=2500&currencies=USD");
  const [ceremonyStatus, setCeremonyStatus] = useState<string>("");

  const previewRequest: BrowserRootRequest = useMemo(() => {
    const now = Math.floor(Date.now() / 1000);
    return {
      request_id: "01J00000000000000000000001",
      principal: { _tag: "member", member_id: "mem_local_operator" },
      iat: now,
      exp: now + Math.max(60, Number(ttlSeconds) || 3600),
      max_depth: 2,
      max_uses: Math.max(1, Number(maxUses) || 1),
      scopes: scopeInput.split("\n").map((s) => s.trim()).filter(Boolean),
      ...(holderKey ? { cnf: { jwk: holderKey.publicJwk } } : {}),
    };
  }, [scopeInput, maxUses, ttlSeconds, holderKey]);

  async function handleSignCeremony() {
    setCeremonyStatus("Generating ephemeral P-256 holder key and prompting passkey...");
    try {
      const holder = holderKey ?? (await generateEphemeralHolderKey());
      setHolderKey(holder);
      const reqWithKey: BrowserRootRequest = { ...previewRequest, cnf: { jwk: holder.publicJwk } };
      const bundle = await signWithBrowserPasskey(reqWithKey, rpId, holder.publicJwk);
      setSignedProof(bundle);
      setCeremonyStatus("Passkey assertion captured in ephemeral memory (zero storage persisted).");
    } catch (err) {
      setCeremonyStatus(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleAttenuate() {
    if (!signedProof || !holderKey) return;
    try {
      const next = await attenuateProofInBrowser(signedProof, holderKey, {
        scopes: childScope.split("\n").map((s) => s.trim()).filter(Boolean),
        maxUses: Math.max(1, Math.min(2, Number(maxUses) || 1)),
        ttlSeconds: 900,
      });
      setSignedProof(next);
      setCeremonyStatus("Appended attenuated ES256 child link in memory.");
    } catch (err) {
      setCeremonyStatus(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <main className="mx-auto max-w-5xl space-y-6 px-4 py-8">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <p className="text-xs font-semibold uppercase tracking-widest text-sky-400">Mandate Spec v1</p>
          <h1 className="text-2xl font-bold tracking-tight text-white">Mandate for Executor</h1>
          <p className="text-sm text-slate-400">Cryptographic, monotonically attenuating tool authority with zero click-fatigue.</p>
        </div>
        <nav className="flex gap-1.5 rounded-lg border border-slate-800 bg-slate-900 p-1 text-xs">
          {(["activity", "sign", "inspect", "demo"] as const).map((key) => (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={`rounded-md px-3 py-1.5 font-medium capitalize ${
                tab === key ? "bg-sky-600 text-white" : "text-slate-300 hover:bg-slate-800"
              }`}
            >
              {key}
            </button>
          ))}
        </nav>
      </header>

      {tab === "activity" && (
        <div className="space-y-6">
          <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h2 className="mb-3 text-base font-semibold text-white">Live Mandate Decisions</h2>
            {decisions.pending && <p className="text-xs text-slate-400">Loading decisions...</p>}
            {decisions.error && <p className="text-xs text-rose-400">{decisions.error}</p>}
            <div className="space-y-2">
              {(decisions.data ?? []).map((item) => (
                <div key={item.id} className="flex flex-wrap items-start justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className={`rounded px-1.5 py-0.5 font-semibold uppercase ${
                        item.decision === "approved" ? "bg-emerald-500/15 text-emerald-300" : "bg-rose-500/15 text-rose-300"
                      }`}>
                        {item.decision}
                      </span>
                      <code className="text-slate-200">{item.toolName}</code>
                      {item.code && <code className="text-amber-300">{item.code}</code>}
                    </div>
                    <p className="text-slate-300">{item.description ?? item.detail}</p>
                    {item.scope && <code className="block text-[11px] text-slate-500">{item.scope}</code>}
                  </div>
                  {item.signUrl && (
                    <a
                      href={item.signUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="rounded-md bg-sky-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-sky-500"
                    >
                      Sign Mandate
                    </a>
                  )}
                </div>
              ))}
              {!decisions.pending && (decisions.data?.length ?? 0) === 0 && (
                <p className="text-xs text-slate-500">No tool decisions recorded yet. Run a demo call or sign a Mandate.</p>
              )}
            </div>
          </section>

          <div className="grid gap-4 md:grid-cols-2">
            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <h3 className="mb-2 text-sm font-semibold text-white">Autonomous Refunds ({refunds.data?.length ?? 0})</h3>
              <ul className="space-y-1.5 text-xs text-slate-300">
                {(refunds.data ?? []).map((r) => (
                  <li key={r.id} className="flex justify-between rounded bg-slate-950 px-2.5 py-1.5">
                    <span>{r.orderId}</span>
                    <span className="font-mono text-emerald-300">{(r.amountCents / 100).toFixed(2)} {r.currency}</span>
                  </li>
                ))}
              </ul>
            </section>
            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <h3 className="mb-2 text-sm font-semibold text-white">Autonomous Merges ({merges.data?.length ?? 0})</h3>
              <ul className="space-y-1.5 text-xs text-slate-300">
                {(merges.data ?? []).map((m) => (
                  <li key={m.id} className="flex justify-between rounded bg-slate-950 px-2.5 py-1.5">
                    <span>{m.repo} ({m.branch})</span>
                    <span className="font-mono text-violet-300">pull/{m.prNumber}</span>
                  </li>
                ))}
              </ul>
            </section>
          </div>
        </div>
      )}

      {tab === "sign" && (
        <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div>
            <h2 className="text-base font-semibold text-white">Sign &amp; Attenuate Mandate (WYSIWYS Preview)</h2>
            <p className="text-xs text-slate-400">Review the exact canonical request bytes before invoking your passkey.</p>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <label className="text-xs text-slate-300">
              Relying Party ID
              <input className="mono mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs" value={rpId} onChange={(e) => setRpId(e.target.value)} />
            </label>
            <label className="text-xs text-slate-300">
              Max Uses
              <input className="mono mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs" value={maxUses} onChange={(e) => setMaxUses(e.target.value)} />
            </label>
            <label className="text-xs text-slate-300">
              TTL (seconds)
              <input className="mono mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs" value={ttlSeconds} onChange={(e) => setTtlSeconds(e.target.value)} />
            </label>
          </div>
          <textarea
            className="mono h-20 w-full rounded-lg border border-slate-700 bg-slate-950 p-2.5 text-xs text-slate-200"
            value={scopeInput}
            onChange={(e) => setScopeInput(e.target.value)}
          />
          <div>
            <p className="mb-1 text-[11px] font-medium uppercase tracking-wide text-slate-400">Exact Canonical Request Bytes</p>
            <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 text-[11px] text-sky-300">
              {canonicalJson(previewRequest)}
            </pre>
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="button" onClick={handleSignCeremony} className="rounded-lg bg-sky-600 px-4 py-2 text-xs font-medium text-white hover:bg-sky-500">
              Sign with Passkey
            </button>
            {signedProof && holderKey && (
              <button type="button" onClick={handleAttenuate} className="rounded-lg border border-emerald-700 bg-emerald-950 px-4 py-2 text-xs font-medium text-emerald-200 hover:bg-emerald-900">
                Attenuate Child Link
              </button>
            )}
          </div>
          {signedProof && (
            <div className="space-y-2">
              <input
                className="mono w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
                value={childScope}
                onChange={(e) => setChildScope(e.target.value)}
                placeholder="Narrowed child scope"
              />
              <pre className="max-h-56 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 text-[11px] text-emerald-300">
                {signedProof}
              </pre>
            </div>
          )}
          {ceremonyStatus && <p className="text-xs text-amber-300">{ceremonyStatus}</p>}
        </section>
      )}

      {tab === "inspect" && <InspectVerifyPanel client={client} initialProof={signedProof} />}
      {tab === "demo" && <DemoPlaygroundPanel client={client} credential={signedProof} />}
    </main>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <MandateApp />
  </StrictMode>,
);
