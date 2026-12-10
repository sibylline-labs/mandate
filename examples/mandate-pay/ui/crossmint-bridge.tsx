import { Component, createContext, useContext, useMemo, type ReactNode } from "react";

export const MANDATE_CROSSMINT_APPEARANCE = {
  variables: {
    fontFamily: "DM Sans, system-ui, sans-serif",
    borderRadius: "10px",
    colors: {
      backgroundPrimary: "#fdfcfb",
      borderPrimary: "#d6d1ca",
      textPrimary: "#0a0a0a",
      textSecondary: "#4d4b48",
      danger: "#b92d1b",
      warning: "#8a5a00",
      accent: "#1a6b3c",
    },
  },
  rules: {
    Label: {
      colors: { text: "#4d4b48" },
    },
    Input: {
      borderRadius: "10px",
      colors: {
        text: "#0a0a0a",
        background: "#f5f2ee",
        border: "#d6d1ca",
        placeholder: "#6f6b66",
      },
    },
  },
};

export const MANDATE_CROSSMINT_APPEARANCE_DARK = {
  variables: {
    fontFamily: "DM Sans, system-ui, sans-serif",
    borderRadius: "10px",
    colors: {
      backgroundPrimary: "#151a21",
      borderPrimary: "#323944",
      textPrimary: "#f5f2ee",
      textSecondary: "#c9c4be",
      danger: "#ff8a66",
      warning: "#f0c36b",
      accent: "#8bc540",
    },
  },
  rules: {
    Label: {
      colors: { text: "#c9c4be" },
    },
    Input: {
      borderRadius: "10px",
      colors: {
        text: "#f5f2ee",
        background: "#0a0c10",
        border: "#323944",
        placeholder: "#8d9299",
      },
    },
  },
};

export interface CrossmintPaymentMethod {
  readonly paymentMethodId: string;
  readonly type: string;
  readonly [key: string]: unknown;
}

export interface CrossmintPaymentMethodManagementRef {
  submit(options?: {
    billingDetails?: {
      address?: {
        country?: string | null;
        line1?: string | null;
        line2?: string | null;
        city?: string | null;
        stateOrRegion?: string | null;
        postalCode?: string | null;
      } | null;
    } | null;
  }): Promise<
    | { status: "selected"; paymentMethod: CrossmintPaymentMethod }
    | { status: "saved"; paymentMethod: CrossmintPaymentMethod }
    | { status: "invalid"; code: string; message: string }
    | { status: "failed"; code: string; message: string }
    | { status: "unavailable"; code: string; message: string }
    | { status: "superseded"; message: string }
  >;
}

export interface CrossmintCvcRecollectionRef {
  submit(): Promise<
    | { status: "complete" }
    | { status: "invalid" | "failed" | "unavailable"; message: string }
    | { status: "refused"; reason: string; message: string }
  >;
}

export interface ProtectedInputField {
  key: string;
  label: string;
  required: boolean;
  handling: "protected";
  input:
    | {
        kind: "text";
        multiline?: false;
        placeholder?: string;
        display?: "masked";
        autoComplete?: string;
        inputMode?: string;
      }
    | { kind: "number" | "integer" };
}

export interface CrossmintProtectedInputRef {
  collect(): Promise<
    | { status: "collected"; input: { protectedInputId: string } }
    | { status: "invalid" | "unavailable"; code: string; message: string }
    | { status: "superseded"; message: string }
  >;
}

export class CrossmintErrorBoundary extends Component<
  { children: ReactNode; fallback?: ReactNode },
  { error?: Error }
> {
  override state: { error?: Error } = {};

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  override render() {
    if (this.state.error) {
      return (
        this.props.fallback ?? (
          <div className="syb-sunken p-3 text-xs text-[var(--syb-danger)]">
            Crossmint UI module notice: {this.state.error.message}
          </div>
        )
      );
    }
    return this.props.children;
  }
}

const CrossmintCtx = createContext<{ apiKey: string; baseUrl: string } | null>(null);

function resolveCrossmintBaseUrl(apiKey: string): string {
  return apiKey.startsWith("ck_staging_") ? "https://staging.crossmint.com" : "https://www.crossmint.com";
}

export function appendSdkParams(params: URLSearchParams, entries: Record<string, unknown>): void {
  for (const [key, val] of Object.entries(entries)) {
    if (val === undefined || val === null || typeof val === "function") continue;
    if (typeof val === "object") {
      params.append(key, JSON.stringify(val));
    } else if (typeof val === "string") {
      if (val !== "undefined") params.append(key, val);
    } else if (typeof val === "boolean" || typeof val === "number") {
      params.append(key, String(val));
    }
  }
}

export interface CrossmintIFrameBridge {
  handshakeWithChild(): Promise<void>;
  on<T = Record<string, unknown>>(event: string, cb: (data: T) => void): () => void;
  sendAction<T = Record<string, unknown>>(args: {
    event: string;
    data: Record<string, unknown>;
    responseEvent: string;
    timeoutMs?: number;
    condition?: (msg: T) => boolean;
  }): Promise<T>;
  dispose(): void;
}

export function createCrossmintIFrameBridge(
  iframe: HTMLIFrameElement,
  targetOrigin: string,
): CrossmintIFrameBridge {
  const listeners = new Map<string, Set<(data: unknown) => void>>();
  let connected = false;
  let inflightHandshake: Promise<void> | null = null;

  const onMessage = (ev: MessageEvent) => {
    if (ev.origin !== targetOrigin || ev.source !== iframe.contentWindow) return;
    const msg = ev.data as { event?: unknown; data?: unknown } | null;
    if (!msg || typeof msg.event !== "string") return;
    const set = listeners.get(msg.event);
    if (!set) return;
    for (const fn of [...set]) fn(msg.data);
  };
  window.addEventListener("message", onMessage);

  const on = <T = Record<string, unknown>>(event: string, cb: (data: T) => void) => {
    const set = listeners.get(event) ?? new Set();
    const wrapped = (d: unknown) => cb(d as T);
    set.add(wrapped);
    listeners.set(event, set);
    return () => {
      set.delete(wrapped);
    };
  };

  const send = (event: string, data: Record<string, unknown>) => {
    iframe.contentWindow?.postMessage({ event, data }, targetOrigin);
  };

  const sendAction = <T = Record<string, unknown>>(args: {
    event: string;
    data: Record<string, unknown>;
    responseEvent: string;
    timeoutMs?: number;
    condition?: (msg: T) => boolean;
  }) =>
    new Promise<T>((resolve, reject) => {
      const timeoutMs = args.timeoutMs ?? 60_000;
      const off = on<T>(args.responseEvent, (payload) => {
        if (args.condition && !args.condition(payload)) return;
        clearTimeout(timer);
        off();
        resolve(payload);
      });
      const timer = setTimeout(() => {
        off();
        reject(new Error(`Timed out waiting for ${args.responseEvent}`));
      }, timeoutMs);
      send(args.event, args.data);
    });

  const handshakeWithChild = () => {
    if (connected) return Promise.resolve();
    if (inflightHandshake) return inflightHandshake;
    inflightHandshake = new Promise<void>((resolve, reject) => {
      const verificationId = crypto.randomUUID();
      let interval: ReturnType<typeof setInterval> | null = null;
      const off = on<{ requestVerificationId?: string }>("handshakeResponse", (payload) => {
        if (payload?.requestVerificationId !== verificationId) return;
        if (interval) clearInterval(interval);
        clearTimeout(timer);
        off();
        send("handshakeComplete", { requestVerificationId: verificationId });
        connected = true;
        resolve();
      });
      const timer = setTimeout(() => {
        if (interval) clearInterval(interval);
        off();
        reject(new Error("Crossmint iframe handshake timed out"));
      }, 10_000);
      send("handshakeRequest", { requestVerificationId: verificationId });
      interval = setInterval(() => {
        send("handshakeRequest", { requestVerificationId: verificationId });
      }, 100);
    }).finally(() => {
      inflightHandshake = null;
    });
    return inflightHandshake;
  };

  return {
    handshakeWithChild,
    on,
    sendAction,
    dispose: () => {
      window.removeEventListener("message", onMessage);
      listeners.clear();
    },
  };
}

export function CrossmintSdkShell({
  apiKey,
  children,
}: {
  apiKey: string;
  children: ReactNode;
}) {
  const ctx = useMemo(
    () => ({ apiKey, baseUrl: resolveCrossmintBaseUrl(apiKey) }),
    [apiKey],
  );
  return (
    <CrossmintErrorBoundary>
      <CrossmintCtx.Provider value={ctx}>{children}</CrossmintCtx.Provider>
    </CrossmintErrorBoundary>
  );
}

export function useCrossmintEnv() {
  const ctx = useContext(CrossmintCtx);
  if (!ctx) throw new Error("CrossmintSdkShell must wrap Crossmint components");
  return ctx;
}
