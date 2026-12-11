import { forwardRef, useEffect, useImperativeHandle, useMemo, useRef, useState } from "react";
import { AgenticVerification } from "@basis-theory/web-agentic";
import {
  appendSdkParams,
  createCrossmintIFrameBridge,
  MANDATE_CROSSMINT_APPEARANCE,
  useCrossmintEnv,
  type CrossmintIFrameBridge,
  type CrossmintProtectedInputRef,
  type ProtectedInputField,
} from "./crossmint-bridge.js";

export const CrossmintProtectedInput = forwardRef<
  CrossmintProtectedInputRef,
  {
    jwt: string;
    field: ProtectedInputField;
    expiresAt?: string;
    appearance?: Omit<typeof MANDATE_CROSSMINT_APPEARANCE, "rules">;
  }
>(function CrossmintProtectedInput(props, ref) {
  const { apiKey, baseUrl } = useCrossmintEnv();
  const fieldJson = JSON.stringify(props.field);
  const appearanceJson = JSON.stringify(props.appearance ?? null);
  const url = useMemo(() => {
    const params = new URLSearchParams();
    appendSdkParams(params, {
      field: JSON.parse(fieldJson),
      appearance: appearanceJson === "null" ? undefined : JSON.parse(appearanceJson),
    });
    if (typeof window !== "undefined") {
      params.set("targetOrigin", window.location.origin);
    }
    return `${baseUrl}/sdk/unstable/protected-input?${params.toString()}`;
  }, [baseUrl, appearanceJson, fieldJson]);

  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const bridgeRef = useRef<CrossmintIFrameBridge | null>(null);
  const propsRef = useRef(props);
  propsRef.current = props;
  const [height, setHeight] = useState(48);

  useEffect(() => {
    const el = iframeRef.current;
    if (!el) return;
    const bridge = createCrossmintIFrameBridge(el, baseUrl);
    bridgeRef.current = bridge;
    bridge.handshakeWithChild().catch(() => {});

    const u1 = bridge.on<{ height?: number }>("ui:height.changed", ({ height: h }) => {
      if (bridgeRef.current === bridge && typeof h === "number" && h >= 0) setHeight(h);
    });

    return () => {
      u1();
      bridge.dispose();
      if (bridgeRef.current === bridge) bridgeRef.current = null;
    };
  }, [baseUrl, url]);

  useImperativeHandle(
    ref,
    () => ({
      async collect() {
        const current = bridgeRef.current;
        if (!current) {
          return {
            status: "unavailable",
            code: "collector_unavailable",
            message: "Protected input not ready.",
          };
        }
        try {
          await current.handshakeWithChild();
          const requestId = crypto.randomUUID();
          const res = await current.sendAction<{
            requestId: string;
            result: Awaited<ReturnType<CrossmintProtectedInputRef["collect"]>>;
          }>({
            event: "protected-input:collect",
            data: {
              requestId,
              jwt: propsRef.current.jwt,
              apiKey,
              expiresAt: propsRef.current.expiresAt,
            },
            responseEvent: "protected-input:result",
            timeoutMs: 30_000,
            condition: (msg) => msg.requestId === requestId,
          });
          return res.result;
        } catch {
          return {
            status: "unavailable",
            code: "collector_unavailable",
            message: "Protected input timed out.",
          };
        }
      },
    }),
    [apiKey],
  );

  return (
    <iframe
      ref={iframeRef}
      src={url}
      title={props.field.label || "Protected input"}
      style={{
        border: "none",
        width: "100%",
        height: `${height}px`,
        display: "block",
        backgroundColor: "transparent",
      }}
    />
  );
});

const BASIS_THEORY_URLS = {
  production: "https://api.basistheory.com/agentic",
  test: "https://api.test.basistheory.com/agentic",
} as const;

export interface OrderIntentWithVerification {
  readonly orderIntentId: string;
  readonly rails: ReadonlyArray<{
    readonly rail: string;
    readonly provider?: string;
    readonly status: string;
  }>;
  readonly verificationConfig: {
    readonly environment: "production" | "test";
    readonly publicApiKey: string;
    readonly allowanceId: string;
  };
}

export function OrderIntentVerification({
  orderIntent,
  displayName,
  dark = false,
  onVerificationComplete,
  onVerificationError,
}: {
  orderIntent: OrderIntentWithVerification;
  displayName?: string;
  dark?: boolean;
  onVerificationComplete?: () => void;
  onVerificationError?: (error: unknown) => void;
}) {
  const completeRef = useRef(onVerificationComplete);
  const errorRef = useRef(onVerificationError);
  completeRef.current = onVerificationComplete;
  errorRef.current = onVerificationError;

  const rail = orderIntent.rails.find(
    (r) => r.rail === "agentic-token" && r.status === "pending_verification",
  );
  const provider = rail?.provider as "vic" | "agentpay" | "link" | undefined;
  const { allowanceId, environment, publicApiKey } = orderIntent.verificationConfig;

  useEffect(() => {
    if (!provider) {
      errorRef.current?.(new Error("Order intent does not have a rail pending verification"));
      return;
    }
    let cancelled = false;
    const client = AgenticVerification({
      apiKey: publicApiKey,
      apiBaseUrl: BASIS_THEORY_URLS[environment],
      displayName: displayName ?? "Mandate Pay",
      appearance: dark
        ? {
            primaryColor: "#8bc540",
            secondaryColor: "#a6da6e",
            backgroundColor: "#151a21",
            fontColor: "#f5f2ee",
            successColor: "#a6da6e",
            errorColor: "#ff8a66",
          }
        : {
            primaryColor: "#1a6b3c",
            secondaryColor: "#124a2a",
            backgroundColor: "#fdfcfb",
            fontColor: "#0a0a0a",
            successColor: "#1a6b3c",
            errorColor: "#b92d1b",
          },
    });
    void client
      .verifyAllowance(allowanceId, { provider })
      .then(() => {
        if (!cancelled) completeRef.current?.();
      })
      .catch((err) => {
        if (!cancelled) errorRef.current?.(err);
      });
    return () => {
      cancelled = true;
      client.dispose();
    };
  }, [allowanceId, dark, displayName, environment, provider, publicApiKey]);

  return null;
}
