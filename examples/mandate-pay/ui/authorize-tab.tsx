import { useMemo, useState } from "react";
import { Fingerprint, KeyRound } from "lucide-react";
import type { Infer } from "apps";
import type { ActiveMandateRecord, StoreProofResult } from "../schema.js";
import { AuthorizeFormBody } from "./authorize-form.js";
import { AuthorizeModeBar } from "./authorize-mode-bar.js";
import { ActiveMandatesList } from "./mandates-list.js";
import {
  attenuateProofInBrowser,
  enrollTouchIdPasskey,
  generateEphemeralHolderKey,
  loadEnrolledPasskey,
  signWithSimulatedKey,
  signWithTouchIdPasskey,
  type BrowserRootRequest,
  type EnrolledPasskey,
  type EphemeralHolderKey,
} from "./passkey.js";
import { clearPageScopeLink, draftFromScopeLink, readPageScopeLink, type ScopeLink } from "./scope-link.js";
import { ScopeLinkNotice } from "./scope-link-notice.js";

type MandateDto = Infer<typeof ActiveMandateRecord>;
type StoreProofDto = Infer<typeof StoreProofResult>;

export function AuthorizeTab({
  rpId,
  origin,
  activeBuyerId,
  mandates,
  holderKeys,
  onSaveHolderKey,
  onStoreProof,
  onRevokeRoot,
}: {
  rpId: string;
  origin: string;
  activeBuyerId: string;
  mandates: ReadonlyArray<MandateDto>;
  holderKeys: Map<string, EphemeralHolderKey>;
  onSaveHolderKey: (rootDigest: string, key: EphemeralHolderKey) => void;
  onStoreProof: (input: {
    proofJson: string;
    label?: string;
    kind?: string;
    buyerId?: string;
  }) => Promise<StoreProofDto>;
  onRevokeRoot: (rootDigest: string) => Promise<void>;
}) {
  const [signingMode, setSigningMode] = useState<"touchid" | "simulated">("touchid");
  const [enrolled, setEnrolled] = useState<EnrolledPasskey | null>(() =>
    loadEnrolledPasskey(rpId, activeBuyerId),
  );
  const [link, setLink] = useState<ScopeLink>(readPageScopeLink);
  const [draft] = useState(() => draftFromScopeLink(link));
  const [label, setLabel] = useState<string>(draft.label);
  const [scopeInput, setScopeInput] = useState<string>(draft.scopes.join("\n"));
  const [maxUses, setMaxUses] = useState<string>(draft.maxUses);
  const [ttlSeconds, setTtlSeconds] = useState<string>(draft.ttlSeconds);
  const [showRawBytes, setShowRawBytes] = useState(false);
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<{ tone: "ok" | "err" | "info"; text: string } | null>(null);

  const scopesList = useMemo(
    () =>
      scopeInput
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean),
    [scopeInput],
  );

  const previewRequest: BrowserRootRequest = useMemo(() => {
    const now = Math.floor(Date.now() / 1000);
    return {
      request_id: `01J${now.toString(36).toUpperCase().padEnd(22, "0").slice(0, 22)}`,
      principal: { _tag: "member", member_id: `buyer:${activeBuyerId}` },
      iat: now,
      exp: now + Math.max(60, Number(ttlSeconds) || 3600),
      max_depth: 2,
      max_uses: Math.max(1, Number(maxUses) || 1),
      scopes: scopesList,
    };
  }, [activeBuyerId, scopesList, maxUses, ttlSeconds]);

  async function handleEnrollTouchId() {
    setBusy(true);
    setStatusMsg({ tone: "info", text: "Prompting Touch ID / platform authenticator to enroll ES256 passkey..." });
    try {
      const cred = await enrollTouchIdPasskey(rpId, activeBuyerId);
      setEnrolled(cred);
      setStatusMsg({
        tone: "ok",
        text: `Passkey enrolled (${cred.credentialId.slice(0, 14)}...) for ${rpId}. Ready to sign.`,
      });
    } catch (err) {
      setStatusMsg({
        tone: "err",
        text: err instanceof Error ? err.message : "Passkey enrollment failed",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleSignAndStore() {
    if (scopesList.length === 0) {
      setStatusMsg({ tone: "err", text: "Enter at least one canonical Mandate scope." });
      return;
    }
    setBusy(true);
    try {
      const holder = await generateEphemeralHolderKey();
      const requestWithKey: BrowserRootRequest = {
        ...previewRequest,
        request_id: `01J${Date.now().toString(36).toUpperCase().padEnd(22, "0").slice(0, 22)}`,
        cnf: { jwk: holder.publicJwk },
      };

      let bundle: string;
      if (signingMode === "touchid") {
        let activeCred = enrolled ?? loadEnrolledPasskey(rpId, activeBuyerId);
        if (!activeCred) {
          setStatusMsg({ tone: "info", text: "Enrolling Touch ID passkey first..." });
          activeCred = await enrollTouchIdPasskey(rpId, activeBuyerId);
          setEnrolled(activeCred);
        }
        setStatusMsg({ tone: "info", text: "Waiting for Touch ID passkey signature..." });
        bundle = await signWithTouchIdPasskey(requestWithKey, rpId, activeCred);
      } else {
        setStatusMsg({ tone: "info", text: "Signing WebAuthn ES256 assertion with in-memory P-256 key..." });
        const simKey = await generateEphemeralHolderKey();
        bundle = await signWithSimulatedKey(requestWithKey, rpId, origin, simKey);
      }

      const stored = await onStoreProof({
        proofJson: bundle,
        label: label.trim() || undefined,
        kind: "root",
        buyerId: activeBuyerId,
      });

      if (!stored.ok || !stored.mandate) {
        setStatusMsg({ tone: "err", text: `${stored.code ?? "error"}: ${stored.detail}` });
        return;
      }

      onSaveHolderKey(stored.mandate.rootDigest, holder);
      if (link._tag !== "none") {
        clearPageScopeLink();
        setLink({ _tag: "none" });
      }
      setStatusMsg({
        tone: "ok",
        text: `Authorized & stored root ${stored.mandate.rootDigest.slice(0, 12)}... (${stored.mandate.scopes.length} scope${stored.mandate.scopes.length > 1 ? "s" : ""}).`,
      });
    } catch (err) {
      setStatusMsg({
        tone: "err",
        text: err instanceof Error ? err.message : "Authorization ceremony failed",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleAttenuateChild(root: MandateDto, targetScope: string, childLabel: string) {
    const holder = holderKeys.get(root.rootDigest);
    if (!holder) {
      setStatusMsg({
        tone: "err",
        text: "Holder cnf.jwk private key is ephemeral per page session. Sign a fresh root to attenuate children.",
      });
      return;
    }
    setBusy(true);
    try {
      const childProof = await attenuateProofInBrowser(root.proofJson, holder, {
        scopes: [targetScope],
        maxUses: Math.max(1, Math.min(2, root.maxUses)),
        ttlSeconds: 900,
      });
      const res = await onStoreProof({
        proofJson: childProof,
        label: childLabel,
        kind: "child",
        buyerId: root.buyerId,
      });
      if (!res.ok) {
        setStatusMsg({ tone: "err", text: `${res.code ?? "error"}: ${res.detail}` });
        return;
      }
      setStatusMsg({
        tone: "ok",
        text: `Attenuated child "${childLabel}" signed with ES256 cnf.jwk and stored.`,
      });
    } catch (err) {
      setStatusMsg({
        tone: "err",
        text: err instanceof Error ? err.message : "Attenuation failed",
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="grid gap-5 lg:grid-cols-12">
        <section className="syb-panel syb-lit p-4 sm:p-6 lg:col-span-7 space-y-5">
          <AuthorizeModeBar
            rpId={rpId}
            activeBuyerId={activeBuyerId}
            signingMode={signingMode}
            setSigningMode={setSigningMode}
            enrolled={enrolled}
            busy={busy}
            onEnrollTouchId={() => void handleEnrollTouchId()}
          />

          <ScopeLinkNotice link={link} scopeInput={scopeInput} />

          <AuthorizeFormBody
            label={label}
            setLabel={setLabel}
            maxUses={maxUses}
            setMaxUses={setMaxUses}
            ttlSeconds={ttlSeconds}
            setTtlSeconds={setTtlSeconds}
            scopeInput={scopeInput}
            setScopeInput={setScopeInput}
            scopesList={scopesList}
            showRawBytes={showRawBytes}
            setShowRawBytes={setShowRawBytes}
            previewRequest={previewRequest}
          />

          <div className="flex flex-wrap items-center gap-3">
            <button type="button" disabled={busy} onClick={handleSignAndStore} className="syb-btn-primary">
              {signingMode === "touchid" ? <Fingerprint className="h-4 w-4" /> : <KeyRound className="h-4 w-4" />}
              Authorize &amp; store Mandate
            </button>
            <span className="text-xs text-[var(--syb-ink-3)]">
              Buyer: <strong className="font-medium text-[var(--syb-ink-2)]">{activeBuyerId}</strong>
            </span>
          </div>

          {statusMsg && (
            <div
              className={`rounded-lg border px-3 py-2 text-xs ${
                statusMsg.tone === "ok"
                  ? "border-[var(--syb-ok)]/35 bg-[var(--syb-ok)]/10 text-[var(--syb-ok)]"
                  : statusMsg.tone === "err"
                    ? "border-[var(--syb-danger)]/35 bg-[var(--syb-danger)]/10 text-[var(--syb-danger)]"
                    : "border-[var(--syb-gold)]/35 bg-[var(--syb-gold)]/10 text-[var(--syb-ink-2)]"
              }`}
            >
              {statusMsg.text}
            </div>
          )}
        </section>

        <ActiveMandatesList
          mandates={mandates}
          holderKeys={holderKeys}
          busy={busy}
          onAttenuateChild={handleAttenuateChild}
          onRevokeRoot={onRevokeRoot}
        />
      </div>
    </div>
  );
}
