import { Fingerprint, KeyRound } from "lucide-react";
import type { EnrolledPasskey } from "./passkey.js";

export function AuthorizeModeBar({
  rpId,
  activeBuyerId,
  signingMode,
  setSigningMode,
  enrolled,
  busy,
  onEnrollTouchId,
}: {
  rpId: string;
  activeBuyerId: string;
  signingMode: "touchid" | "simulated";
  setSigningMode: (mode: "touchid" | "simulated") => void;
  enrolled: EnrolledPasskey | null;
  busy: boolean;
  onEnrollTouchId: () => void;
}) {
  return (
    <>
      <div>
        <p className="syb-eyebrow syb-eyebrow-dot">WYSIWYS Ceremony · {rpId}</p>
        <div className="mt-1 flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-serif-display text-2xl font-medium tracking-tight">
            Authorize Mandate root
          </h2>

          <div className="syb-sunken inline-flex shrink-0 p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setSigningMode("touchid")}
              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 font-medium transition ${
                signingMode === "touchid"
                  ? "bg-[var(--syb-panel)] text-[var(--syb-ink)] shadow-xs"
                  : "text-[var(--syb-ink-3)] hover:text-[var(--syb-ink-2)]"
              }`}
            >
              <Fingerprint className="h-3.5 w-3.5 text-[var(--syb-gold)]" />
              Touch ID
            </button>
            <button
              type="button"
              onClick={() => setSigningMode("simulated")}
              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 font-medium transition ${
                signingMode === "simulated"
                  ? "bg-[var(--syb-panel)] text-[var(--syb-ink)] shadow-xs"
                  : "text-[var(--syb-ink-3)] hover:text-[var(--syb-ink-2)]"
              }`}
            >
              <KeyRound className="h-3.5 w-3.5" />
              Simulated key
            </button>
          </div>
        </div>
      </div>

      {signingMode === "touchid" && (
        <div className="syb-sunken flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 text-xs">
          <div className="flex items-center gap-2 text-[var(--syb-ink-2)]">
            <Fingerprint className="h-4 w-4 text-[var(--syb-gold)]" />
            {enrolled ? (
              <span>
                Touch ID passkey enrolled{" "}
                <code className="text-[11px] text-[var(--syb-ink-3)]">
                  {enrolled.credentialId.slice(0, 16)}…
                </code>
              </span>
            ) : (
              <span>No platform passkey enrolled yet for {activeBuyerId}.</span>
            )}
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={onEnrollTouchId}
            className="syb-btn-secondary !h-7 !px-3 !text-xs"
          >
            {enrolled ? "Re-enroll" : "Enroll Touch ID"}
          </button>
        </div>
      )}
    </>
  );
}
