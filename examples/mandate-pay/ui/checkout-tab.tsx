import { useRef, useState } from "react";
import { RefreshCw, XCircle } from "lucide-react";
import type { Infer } from "apps";
import type {
  ActiveMandateRecord,
  CheckoutActionResult,
  CheckoutRunRecord,
  CrossmintCardsResult,
  UiConfigResult,
} from "../schema.js";
import { CheckoutRunAction, type RequiredActionEnvelope } from "./checkout-run-action.js";
import { CheckoutRunsPanel } from "./checkout-runs-panel.js";
import { CheckoutStartForm } from "./checkout-start-form.js";
import type { CrossmintProtectedInputRef } from "./crossmint-panel.js";

type MandateDto = Infer<typeof ActiveMandateRecord>;
type CheckoutRunDto = Infer<typeof CheckoutRunRecord>;
type CheckoutActionDto = Infer<typeof CheckoutActionResult>;
type CrossmintCardsDto = Infer<typeof CrossmintCardsResult>;
type UiConfigDto = Infer<typeof UiConfigResult>;

export interface CheckoutTabProps {
  isDark?: boolean;
  uiConfig: UiConfigDto;
  mandates: ReadonlyArray<MandateDto>;
  cardsResult: CrossmintCardsDto | null;
  checkoutRuns: ReadonlyArray<CheckoutRunDto>;
  onStartCheckout: (input: {
    startUrl: string;
    task: string;
    maxCostCents: number;
    currency: string;
    mandateId?: string;
  }) => Promise<CheckoutActionDto>;
  onPollCheckout: (runId: string) => Promise<CheckoutActionDto>;
  onSubmitForm: (input: { runId: string; requestId: string; answers: Record<string, unknown> }) => Promise<CheckoutActionDto>;
  onPayCheckout: (input: {
    runId: string;
    requestId: string;
    paymentMethodId: string;
    amountCents: number;
    currency: string;
    merchantName: string;
    merchantUrl: string;
    merchantCountryCode: string;
    mandateId?: string;
    orderIntentId?: string;
  }) => Promise<CheckoutActionDto>;
  onCancelCheckout: (runId: string) => Promise<CheckoutActionDto>;
}

export function CheckoutTab(props: CheckoutTabProps) {
  const { isDark = false, uiConfig, mandates, cardsResult, checkoutRuns } = props;
  const activeMandates = mandates.filter((m) => !m.revokedAt && m.maxCents > 0);
  const [selectedMandateId, setSelectedMandateId] = useState<string>(activeMandates[0]?.id ?? "");
  const [selectedPmId, setSelectedPmId] = useState<string>(cardsResult?.paymentMethods[0]?.paymentMethodId ?? "");
  const [startUrl, setStartUrl] = useState("https://www.curzon.com");
  const [task, setTask] = useState("Book 1 standard evening seat at Curzon Victoria within GBP 20.00.");
  const [maxCostMajor, setMaxCostMajor] = useState("20.00");
  const [currency, setCurrency] = useState("GBP");
  const [activeRunId, setActiveRunId] = useState<string>(checkoutRuns[0]?.runId ?? "");
  const [liveRunPayload, setLiveRunPayload] = useState<Record<string, unknown> | null>(null);
  const [messages, setMessages] = useState<Array<Record<string, unknown>>>([]);
  const [formAnswers, setFormAnswers] = useState<Record<string, unknown>>({});
  const protectedRefs = useRef<Record<string, CrossmintProtectedInputRef | null>>({});
  const [verifyingIntent, setVerifyingIntent] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);
  const [statusBanner, setStatusBanner] = useState<{ tone: "ok" | "err" | "info"; text: string } | null>(null);

  const effectiveMandateId = selectedMandateId || activeMandates[0]?.id || "";
  const effectivePmId = selectedPmId || cardsResult?.paymentMethods[0]?.paymentMethodId || "";
  const selectedMandate = mandates.find((m) => m.id === effectiveMandateId);

  async function handleStart() {
    const maxCostCents = Math.round(Number(maxCostMajor) * 100);
    if (!Number.isFinite(maxCostCents) || maxCostCents < 1) {
      setStatusBanner({ tone: "err", text: "Enter a valid positive max cost." });
      return;
    }
    setBusy(true);
    try {
      const res = await props.onStartCheckout({
        startUrl,
        task,
        maxCostCents,
        currency,
        ...(effectiveMandateId ? { mandateId: effectiveMandateId } : {}),
      });
      if (!res.ok) {
        setStatusBanner({
          tone: "err",
          text: `${res.code ?? "blocked"} (${res.upstreamCalls} upstream calls): ${res.detail ?? "Denied"}`,
        });
        return;
      }
      if (res.runId) setActiveRunId(res.runId);
      if (res.run && typeof res.run === "object") setLiveRunPayload(res.run as Record<string, unknown>);
      setStatusBanner({ tone: "ok", text: `Checkout run ${res.runId} started (${res.upstreamCalls} upstream call).` });
    } finally {
      setBusy(false);
    }
  }

  async function handlePoll(runId: string) {
    if (!runId) return;
    setBusy(true);
    try {
      const res = await props.onPollCheckout(runId);
      if (!res.ok) {
        setStatusBanner({ tone: "err", text: `${res.code ?? "error"}: ${res.detail ?? "Poll failed"}` });
        return;
      }
      if (res.run && typeof res.run === "object") setLiveRunPayload(res.run as Record<string, unknown>);
      if (Array.isArray(res.messages)) {
        setMessages(res.messages.filter((m): m is Record<string, unknown> => typeof m === "object" && m !== null));
      }
    } finally {
      setBusy(false);
    }
  }

  const requiredAction =
    liveRunPayload?.status === "awaiting_input" && liveRunPayload.requiredAction
      ? (liveRunPayload.requiredAction as RequiredActionEnvelope)
      : null;

  async function handleSubmitDynamicForm() {
    if (!activeRunId || !requiredAction || requiredAction.request.interaction.kind !== "form") return;
    setBusy(true);
    try {
      const collected: Record<string, unknown> = {};
      for (const f of requiredAction.request.interaction.fields) {
        if (f.handling === "protected") {
          const ref = protectedRefs.current[f.key];
          if (!ref) throw new Error(`Protected field ${f.key} is not mounted`);
          const res = await ref.collect();
          if (res.status !== "collected") throw new Error(`${f.label}: ${res.message}`);
          collected[f.key] = res.input;
        } else if (formAnswers[f.key] !== undefined && formAnswers[f.key] !== "") {
          collected[f.key] = formAnswers[f.key];
        }
      }
      const out = await props.onSubmitForm({ runId: activeRunId, requestId: requiredAction.requestId, answers: collected });
      setStatusBanner({
        tone: out.ok ? "ok" : "err",
        text: out.ok ? "Form submitted to checkout agent." : `${out.code}: ${out.detail}`,
      });
      if (out.ok) {
        setFormAnswers({});
        await handlePoll(activeRunId);
      }
    } catch (err) {
      setStatusBanner({ tone: "err", text: err instanceof Error ? err.message : "Form submit failed" });
    } finally {
      setBusy(false);
    }
  }

  async function handleAuthorizeAndPay(existingIntentId?: string) {
    if (!activeRunId || !requiredAction || requiredAction.request.interaction.kind !== "payment") return;
    if (!effectivePmId) {
      setStatusBanner({ tone: "err", text: "Select or save a Crossmint payment method in Cards & Vault first." });
      return;
    }
    const { amount, merchant } = requiredAction.request.interaction;
    const rawVal = Number(amount.value ?? amount.amount ?? maxCostMajor);
    const amountCents = Math.round(rawVal * 100);
    setBusy(true);
    try {
      const res = await props.onPayCheckout({
        runId: activeRunId,
        requestId: requiredAction.requestId,
        paymentMethodId: effectivePmId,
        amountCents,
        currency: amount.currency || currency,
        merchantName: merchant.name,
        merchantUrl: merchant.url,
        merchantCountryCode: merchant.countryCode,
        ...(effectiveMandateId ? { mandateId: effectiveMandateId } : {}),
        ...(existingIntentId ? { orderIntentId: existingIntentId } : {}),
      });
      if (!res.ok) {
        setStatusBanner({ tone: "err", text: `${res.code}: ${res.detail}` });
        return;
      }
      if (res.stage === "pending_verification" && res.orderIntent && typeof res.orderIntent === "object") {
        setVerifyingIntent(res.orderIntent as Record<string, unknown>);
        setStatusBanner({ tone: "info", text: "Awaiting cardholder allowance verification..." });
      } else {
        setVerifyingIntent(null);
        setStatusBanner({ tone: "ok", text: `Payment submitted (${res.orderIntentId}).` });
        await handlePoll(activeRunId);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="grid gap-5 lg:grid-cols-12">
        <CheckoutStartForm
          activeMandates={activeMandates}
          selectedMandate={selectedMandate}
          effectiveMandateId={effectiveMandateId}
          setSelectedMandateId={setSelectedMandateId}
          effectivePmId={effectivePmId}
          setSelectedPmId={setSelectedPmId}
          cardsResult={cardsResult}
          startUrl={startUrl}
          setStartUrl={setStartUrl}
          task={task}
          setTask={setTask}
          maxCostMajor={maxCostMajor}
          setMaxCostMajor={setMaxCostMajor}
          currency={currency}
          setCurrency={setCurrency}
          busy={busy}
          onStart={() => void handleStart()}
          statusBanner={statusBanner}
        />

        <section className="syb-panel p-4 sm:p-6 lg:col-span-7 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="syb-eyebrow syb-eyebrow-dot">Run inspector</p>
              <h3 className="font-serif-display mt-1 text-xl font-medium">
                {activeRunId ? <span className="font-mono-data text-base">{activeRunId}</span> : "No active run"}
              </h3>
            </div>
            {activeRunId && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handlePoll(activeRunId)}
                  className="syb-btn-secondary !h-8 !px-3 !text-xs"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Poll
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void props.onCancelCheckout(activeRunId)}
                  className="syb-btn-danger !h-8 !px-3 !text-xs"
                >
                  <XCircle className="h-3.5 w-3.5" />
                  Cancel
                </button>
              </div>
            )}
          </div>

          <CheckoutRunAction
            isDark={isDark}
            uiConfig={uiConfig}
            requiredAction={requiredAction}
            formAnswers={formAnswers}
            setFormAnswers={setFormAnswers}
            protectedRefs={protectedRefs}
            verifyingIntent={verifyingIntent}
            busy={busy}
            onSubmitForm={() => void handleSubmitDynamicForm()}
            onAuthorizeAndPay={(id) => void handleAuthorizeAndPay(id)}
            onVerificationError={(err) =>
              setStatusBanner({
                tone: "err",
                text: `Verification error: ${err instanceof Error ? err.message : String(err)}`,
              })
            }
          />

          <CheckoutRunsPanel messages={messages} checkoutRuns={checkoutRuns} onSelectRun={setActiveRunId} />
        </section>
      </div>
    </div>
  );
}
