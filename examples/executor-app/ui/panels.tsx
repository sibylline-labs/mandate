import { useState } from "react";
import { mutationReference, queryReference, type createAppClient } from "apps/client";
import type {
  inspectMandate,
  issueRefund,
  mergePr,
  requestMandateAuthority,
  verifyMandate,
} from "../index.js";
import {
  InspectSummary,
  MergeRecord,
  RefundRecord,
  SignPromptResult,
  VerifySummary,
} from "../schema.js";

type AppClient = ReturnType<typeof createAppClient>;

export function InspectVerifyPanel({ client, initialProof }: { readonly client: AppClient; readonly initialProof: string }) {
  const [proofJson, setProofJson] = useState(initialProof);
  const [requiredScope, setRequiredScope] = useState("mandate:refund:issue?amount_cents=2500&currencies=USD");
  const [inspectOut, setInspectOut] = useState<string>("");
  const [verifyOut, setVerifyOut] = useState<string>("");
  const [busy, setBusy] = useState(false);

  async function onInspect() {
    setBusy(true);
    try {
      const res = await client.query(queryReference<typeof inspectMandate>("mandate.inspect"), { proofJson }, InspectSummary);
      setInspectOut(JSON.stringify(res, null, 2));
    } catch (err) {
      setInspectOut(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function onVerify() {
    setBusy(true);
    try {
      const res = await client.query(
        queryReference<typeof verifyMandate>("mandate.verify"),
        { proofJson, ...(requiredScope.trim() ? { requiredScope: requiredScope.trim() } : {}) },
        VerifySummary,
      );
      setVerifyOut(JSON.stringify(res, null, 2));
    } catch (err) {
      setVerifyOut(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
      <div>
        <h2 className="text-base font-semibold text-slate-100">Inspect &amp; Dry-Run Verify</h2>
        <p className="text-xs text-slate-400">Decode any `mandate-proof@1` bundle and check coverage against a target scope.</p>
      </div>
      <textarea
        className="mono h-40 w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
        placeholder='Paste mandate-proof@1 JSON bundle...'
        value={proofJson}
        onChange={(e) => setProofJson(e.target.value)}
      />
      <div className="flex flex-col gap-2 sm:flex-row">
        <input
          className="mono flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          value={requiredScope}
          onChange={(e) => setRequiredScope(e.target.value)}
          placeholder="Optional target scope (mandate:refund:issue?...)"
        />
        <button
          type="button"
          disabled={busy || !proofJson.trim()}
          onClick={onInspect}
          className="rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-100 hover:bg-slate-700 disabled:opacity-50"
        >
          Inspect
        </button>
        <button
          type="button"
          disabled={busy || !proofJson.trim()}
          onClick={onVerify}
          className="rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
        >
          Verify Scope
        </button>
      </div>
      {(inspectOut || verifyOut) && (
        <div className="grid gap-3 md:grid-cols-2">
          {inspectOut && (
            <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs text-emerald-300">{inspectOut}</pre>
          )}
          {verifyOut && (
            <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs text-sky-300">{verifyOut}</pre>
          )}
        </div>
      )}
    </section>
  );
}

export function DemoPlaygroundPanel({ client, credential }: { readonly client: AppClient; readonly credential: string }) {
  const [orderId, setOrderId] = useState("ord_1042");
  const [amountCents, setAmountCents] = useState("1500");
  const [currency, setCurrency] = useState("USD");
  const [repo, setRepo] = useState("acme/payments");
  const [prNumber, setPrNumber] = useState("42");
  const [manualCred, setManualCred] = useState(credential);
  const [outcome, setOutcome] = useState<string>("");

  const activeCred = manualCred.trim() || credential.trim();

  async function runRefund() {
    setOutcome("Executing refunds.issue...");
    try {
      const res = await client.mutate(
        mutationReference<typeof issueRefund>("refunds.issue"),
        {
          orderId,
          amountCents: Number(amountCents),
          currency,
          reason: "demo_ui",
          ...(activeCred ? { _mandate: activeCred } : {}),
        },
        RefundRecord,
      );
      setOutcome(`Approved autonomously:\n${JSON.stringify(res, null, 2)}`);
    } catch (err) {
      setOutcome(`Blocked by Mandate policy: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  async function runMerge() {
    setOutcome("Executing github.mergePr...");
    try {
      const res = await client.mutate(
        mutationReference<typeof mergePr>("github.mergePr"),
        {
          repo,
          prNumber: Number(prNumber),
          branch: "main",
          labels: ["approved"],
          ...(activeCred ? { _mandate: activeCred } : {}),
        },
        MergeRecord,
      );
      setOutcome(`Approved autonomously:\n${JSON.stringify(res, null, 2)}`);
    } catch (err) {
      setOutcome(`Blocked by Mandate policy: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  async function requestPrompt() {
    setOutcome("Requesting signing URL...");
    try {
      const scope = `mandate:refund:issue?amount_cents=${Number(amountCents)}&currencies=${currency.toUpperCase()}`;
      const res = await client.mutate(
        mutationReference<typeof requestMandateAuthority>("mandate.requestAuthority"),
        { scope, maxUses: 2, maxDepth: 1 },
        SignPromptResult,
      );
      setOutcome(JSON.stringify(res, null, 2));
    } catch (err) {
      setOutcome(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
      <div>
        <h2 className="text-base font-semibold text-slate-100">Demo Tool Execution</h2>
        <p className="text-xs text-slate-400">Test `review-refunds` and `github-merge` under live `withMandateApprovals` enforcement.</p>
      </div>
      <textarea
        className="mono h-24 w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs text-slate-200"
        placeholder="Optional Tier 1 mandate-proof@1 JSON or Tier 2 mnd_ handle (memory-only)"
        value={manualCred}
        onChange={(e) => setManualCred(e.target.value)}
      />
      <div className="grid gap-4 md:grid-cols-2">
        <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3">
          <div className="text-xs font-semibold uppercase tracking-wide text-sky-400">review-refunds</div>
          <div className="grid grid-cols-3 gap-2">
            <input className="rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs" value={orderId} onChange={(e) => setOrderId(e.target.value)} />
            <input className="rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs" value={amountCents} onChange={(e) => setAmountCents(e.target.value)} />
            <input className="rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs" value={currency} onChange={(e) => setCurrency(e.target.value)} />
          </div>
          <div className="flex gap-2 pt-1">
            <button type="button" onClick={runRefund} className="rounded bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500">
              Run refunds.issue
            </button>
            <button type="button" onClick={requestPrompt} className="rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800">
              Request sign_url
            </button>
          </div>
        </div>
        <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3">
          <div className="text-xs font-semibold uppercase tracking-wide text-violet-400">github-merge</div>
          <div className="grid grid-cols-2 gap-2">
            <input className="rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs" value={repo} onChange={(e) => setRepo(e.target.value)} />
            <input className="rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs" value={prNumber} onChange={(e) => setPrNumber(e.target.value)} />
          </div>
          <button type="button" onClick={runMerge} className="mt-1 rounded bg-violet-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-violet-500">
            Run github.mergePr
          </button>
        </div>
      </div>
      {outcome && <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs text-slate-200">{outcome}</pre>}
    </section>
  );
}
