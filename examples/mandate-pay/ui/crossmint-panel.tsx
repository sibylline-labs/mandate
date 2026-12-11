import { forwardRef, useEffect, useImperativeHandle, useMemo, useRef, useState } from "react";
import {
  appendSdkParams,
  createCrossmintIFrameBridge,
  MANDATE_CROSSMINT_APPEARANCE,
  useCrossmintEnv,
  type CrossmintCvcRecollectionRef,
  type CrossmintIFrameBridge,
  type CrossmintPaymentMethod,
  type CrossmintPaymentMethodManagementRef,
} from "./crossmint-bridge.js";
import { useStableIframeJwt } from "./jwt-latch.js";

export * from "./crossmint-bridge.js";
export * from "./crossmint-checkout-widgets.js";

export const CrossmintPaymentMethodManagement = forwardRef<
  CrossmintPaymentMethodManagementRef,
  {
    jwt: string;
    appearance?: typeof MANDATE_CROSSMINT_APPEARANCE;
    allowedModes?: Array<"new" | "existing">;
    onReady?: () => void;
    onChange?: (ev: { mode: "new" | "existing"; empty: boolean; complete: boolean }) => void;
    onPaymentMethodSelected?: (pm: CrossmintPaymentMethod) => void | Promise<void>;
  }
>(function CrossmintPaymentMethodManagement(props, ref) {
  const { apiKey, baseUrl } = useCrossmintEnv();
  const stableJwt = useStableIframeJwt(props.jwt);
  const allowedModesJson = JSON.stringify(props.allowedModes ?? null);
  const appearanceJson = JSON.stringify(props.appearance ?? null);
  const url = useMemo(() => {
    const params = new URLSearchParams();
    appendSdkParams(params, {
      jwt: stableJwt,
      appearance: appearanceJson === "null" ? undefined : JSON.parse(appearanceJson),
      allowedModes: allowedModesJson === "null" ? undefined : JSON.parse(allowedModesJson),
      fields: { billingDetails: { address: true } },
    });
    params.append("hideSubmitButton", "true");
    params.append("hostShowsSubmitErrors", "true");
    params.append("apiKey", apiKey);
    params.append(
      "sdkMetadata",
      JSON.stringify({ name: "@sibylline-labs/mandate-pay", version: "0.1.0" }),
    );
    return `${baseUrl}/sdk/unstable/payment-method-management?${params.toString()}`;
  }, [apiKey, baseUrl, allowedModesJson, appearanceJson, stableJwt]);

  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const bridgeRef = useRef<CrossmintIFrameBridge | null>(null);
  const propsRef = useRef(props);
  propsRef.current = props;
  const [height, setHeight] = useState(320);

  useEffect(() => {
    const el = iframeRef.current;
    if (!el) return;
    const bridge = createCrossmintIFrameBridge(el, baseUrl);
    bridgeRef.current = bridge;
    bridge.handshakeWithChild().catch(() => {});

    const u1 = bridge.on<{ height?: number }>("ui:height.changed", ({ height: h }) => {
      if (bridgeRef.current === bridge && typeof h === "number" && h > 0) setHeight(h);
    });
    const u2 = bridge.on("payment-method:ready", () => {
      if (bridgeRef.current === bridge) propsRef.current.onReady?.();
    });
    const u3 = bridge.on<{ mode: "new" | "existing"; empty: boolean; complete: boolean }>(
      "payment-method:change",
      (ev) => {
        if (bridgeRef.current === bridge) propsRef.current.onChange?.(ev);
      },
    );
    const u4 = bridge.on<CrossmintPaymentMethod>("payment-method:selected", (pm) => {
      if (bridgeRef.current === bridge) void propsRef.current.onPaymentMethodSelected?.(pm);
    });

    return () => {
      u1();
      u2();
      u3();
      u4();
      bridge.dispose();
      if (bridgeRef.current === bridge) bridgeRef.current = null;
    };
  }, [baseUrl, url]);

  useImperativeHandle(
    ref,
    () => ({
      async submit(options) {
        const current = bridgeRef.current;
        if (!current) {
          return {
            status: "unavailable",
            code: "not_ready",
            message: "Payment method iframe has not loaded yet.",
          };
        }
        try {
          await current.handshakeWithChild();
          const requestId = crypto.randomUUID();
          const res = await current.sendAction<{
            requestId: string;
            result: Awaited<ReturnType<CrossmintPaymentMethodManagementRef["submit"]>>;
          }>({
            event: "payment-method:submit",
            data: { requestId, billingDetails: options?.billingDetails },
            responseEvent: "payment-method:result",
            timeoutMs: 60_000,
            condition: (msg) => msg.requestId === requestId,
          });
          return res.result;
        } catch {
          return {
            status: "unavailable",
            code: "timeout",
            message: "Payment method iframe timed out.",
          };
        }
      },
    }),
    [],
  );

  return (
    <iframe
      ref={iframeRef}
      src={url}
      id="crossmint-payment-method-management.iframe"
      title="Crossmint Payment Method Management"
      allow="payment *; microphone; camera"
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

export const CrossmintCvcRecollection = forwardRef<
  CrossmintCvcRecollectionRef,
  {
    jwt: string;
    paymentMethodId: string;
    appearance?: typeof MANDATE_CROSSMINT_APPEARANCE;
    onComplete?: () => void;
    onError?: (error: { retriable: boolean; reason: string; message: string }) => void;
  }
>(function CrossmintCvcRecollection(props, ref) {
  const { apiKey, baseUrl } = useCrossmintEnv();
  const stableJwt = useStableIframeJwt(props.jwt);
  const appearanceJson = JSON.stringify(props.appearance ?? null);
  const url = useMemo(() => {
    const params = new URLSearchParams();
    appendSdkParams(params, {
      jwt: stableJwt,
      paymentMethodId: props.paymentMethodId,
      appearance: appearanceJson === "null" ? undefined : JSON.parse(appearanceJson),
    });
    params.append("apiKey", apiKey);
    params.append(
      "sdkMetadata",
      JSON.stringify({ name: "@sibylline-labs/mandate-pay", version: "0.1.0" }),
    );
    return `${baseUrl}/sdk/unstable/cvc-recollection?${params.toString()}`;
  }, [apiKey, baseUrl, appearanceJson, stableJwt, props.paymentMethodId]);

  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const bridgeRef = useRef<CrossmintIFrameBridge | null>(null);
  const propsRef = useRef(props);
  propsRef.current = props;
  const [height, setHeight] = useState(180);

  useEffect(() => {
    const el = iframeRef.current;
    if (!el) return;
    const bridge = createCrossmintIFrameBridge(el, baseUrl);
    bridgeRef.current = bridge;
    bridge.handshakeWithChild().catch(() => {});

    const u1 = bridge.on<{ height?: number }>("ui:height.changed", ({ height: h }) => {
      if (bridgeRef.current === bridge && typeof h === "number" && h > 0) setHeight(h);
    });
    const u2 = bridge.on("cvc:complete", () => {
      if (bridgeRef.current === bridge) propsRef.current.onComplete?.();
    });
    const u3 = bridge.on<{ retriable: boolean; reason: string; message: string }>("cvc:error", (err) => {
      if (bridgeRef.current === bridge) propsRef.current.onError?.(err);
    });

    return () => {
      u1();
      u2();
      u3();
      bridge.dispose();
      if (bridgeRef.current === bridge) bridgeRef.current = null;
    };
  }, [baseUrl, url]);

  useImperativeHandle(
    ref,
    () => ({
      async submit() {
        const current = bridgeRef.current;
        if (!current) return { status: "unavailable", message: "CVC iframe not loaded yet." };
        try {
          await current.handshakeWithChild();
          const requestId = crypto.randomUUID();
          const res = await current.sendAction<{
            requestId: string;
            result: Awaited<ReturnType<CrossmintCvcRecollectionRef["submit"]>>;
          }>({
            event: "cvc:submit",
            data: { requestId },
            responseEvent: "cvc:result",
            timeoutMs: 60_000,
            condition: (msg) => msg.requestId === requestId,
          });
          return res.result;
        } catch {
          return { status: "unavailable", message: "CVC recollection timed out." };
        }
      },
    }),
    [],
  );

  return (
    <iframe
      ref={iframeRef}
      src={url}
      id="crossmint-cvc-recollection.iframe"
      title="Crossmint CVC Recollection"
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
