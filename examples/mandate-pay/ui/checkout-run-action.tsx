import type { MutableRefObject } from "react";
import { ShieldCheck } from "lucide-react";
import type { Infer } from "apps";
import type { UiConfigResult } from "../schema.js";
import {
  CrossmintProtectedInput,
  CrossmintSdkShell,
  MANDATE_CROSSMINT_APPEARANCE,
  MANDATE_CROSSMINT_APPEARANCE_DARK,
  OrderIntentVerification,
  type CrossmintProtectedInputRef,
  type ProtectedInputField,
} from "./crossmint-panel.js";

type UiConfigDto = Infer<typeof UiConfigResult>;

export interface FormFieldDescriptor {
  key: string;
  label: string;
  required: boolean;
  handling: "standard" | "protected";
  input: {
    kind: string;
    display?: string;
    placeholder?: string;
    options?: Array<{ value: string; label: string }>;
  };
}

export interface RequiredActionEnvelope {
  requestId: string;
  request: {
    question?: string;
    interaction:
      | { kind: "form"; fields: FormFieldDescriptor[] }
      | {
          kind: "payment";
          amount: { value?: string; amount?: string; currency: string };
          merchant: { name: string; url: string; countryCode: string };
        };
  };
}

export function CheckoutRunAction({
  isDark,
  uiConfig,
  requiredAction,
  formAnswers,
  setFormAnswers,
  protectedRefs,
  verifyingIntent,
  busy,
  onSubmitForm,
  onAuthorizeAndPay,
  onVerificationError,
}: {
  isDark: boolean;
  uiConfig: UiConfigDto;
  requiredAction: RequiredActionEnvelope | null;
  formAnswers: Record<string, unknown>;
  setFormAnswers: (next: Record<string, unknown>) => void;
  protectedRefs: MutableRefObject<Record<string, CrossmintProtectedInputRef | null>>;
  verifyingIntent: Record<string, unknown> | null;
  busy: boolean;
  onSubmitForm: () => void;
  onAuthorizeAndPay: (existingIntentId?: string) => void;
  onVerificationError: (err: unknown) => void;
}) {
  if (!requiredAction) return null;

  if (requiredAction.request.interaction.kind === "form") {
    return (
      <div className="syb-raised space-y-3 p-4">
        <p className="text-xs font-medium text-[var(--syb-gold)]">
          Agent asks: {requiredAction.request.question ?? "Provide checkout details"}
        </p>
        {requiredAction.request.interaction.fields.map((f) =>
          f.handling === "protected" && uiConfig.crossmintClientKey && uiConfig.crossmintBuyerJwt ? (
            <div key={f.key} className="space-y-1">
              <label className="text-xs font-medium text-[var(--syb-ink-2)]">
                {f.label}
                {f.required ? " *" : ""} <span className="text-[11px] text-[var(--syb-gold)]">(Protected)</span>
              </label>
              <CrossmintSdkShell apiKey={uiConfig.crossmintClientKey}>
                <CrossmintProtectedInput
                  ref={(r) => {
                    protectedRefs.current[f.key] = r;
                  }}
                  jwt={uiConfig.crossmintBuyerJwt}
                  field={f as unknown as ProtectedInputField}
                  appearance={isDark ? MANDATE_CROSSMINT_APPEARANCE_DARK : MANDATE_CROSSMINT_APPEARANCE}
                />
              </CrossmintSdkShell>
            </div>
          ) : (
            <label key={f.key} className="block text-xs font-medium text-[var(--syb-ink-2)]">
              {f.label}
              {f.required ? " *" : ""}
              <input
                type={f.input.display === "masked" ? "password" : "text"}
                className="syb-input mt-1 w-full"
                value={String(formAnswers[f.key] ?? "")}
                onChange={(e) => setFormAnswers({ ...formAnswers, [f.key]: e.target.value })}
              />
            </label>
          ),
        )}
        <button
          type="button"
          disabled={busy}
          onClick={onSubmitForm}
          className="syb-btn-primary !h-8 !px-4 !text-xs"
        >
          Submit form answers
        </button>
      </div>
    );
  }

  return (
    <div className="syb-raised space-y-3 p-4">
      <div className="flex items-center gap-2 text-xs font-medium text-[var(--syb-gold)]">
        <ShieldCheck className="h-4 w-4" />
        Payment request: {requiredAction.request.interaction.amount.value ?? requiredAction.request.interaction.amount.amount}{" "}
        {requiredAction.request.interaction.amount.currency} at{" "}
        {requiredAction.request.interaction.merchant.name}
      </div>
      <button
        type="button"
        disabled={busy}
        onClick={() => onAuthorizeAndPay()}
        className="syb-btn-primary !h-8 !px-4 !text-xs"
      >
        Approve order intent &amp; pay
      </button>
      {verifyingIntent && uiConfig.crossmintClientKey && (
        <CrossmintSdkShell apiKey={uiConfig.crossmintClientKey}>
          <OrderIntentVerification
            orderIntent={verifyingIntent as never}
            displayName="Mandate Pay"
            dark={isDark}
            onVerificationComplete={() => {
              const intentId = String(verifyingIntent.orderIntentId ?? "");
              onAuthorizeAndPay(intentId);
            }}
            onVerificationError={onVerificationError}
          />
        </CrossmintSdkShell>
      )}
    </div>
  );
}
