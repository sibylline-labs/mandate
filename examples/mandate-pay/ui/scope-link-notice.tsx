import type { ScopeLink } from "./scope-link.js";

export function ScopeLinkNotice({ link, scopeInput }: { link: ScopeLink; scopeInput: string }) {
  if (link._tag === "refused" && scopeInput.trim() === "") {
    return (
      <div
        role="alert"
        className="rounded-lg border border-[var(--syb-danger)]/35 bg-[var(--syb-danger)]/10 px-3 py-2 text-xs text-[var(--syb-danger)]"
      >
        <strong className="font-semibold">This signing link was refused.</strong> {link.detail} Ask the sender for a new
        link, or pick a preset.
      </div>
    );
  }
  if (link._tag === "prefilled" && scopeInput === link.scopes.join("\n")) {
    return (
      <div
        role="status"
        className="rounded-lg border border-[var(--syb-gold)]/35 bg-[var(--syb-gold)]/10 px-3 py-2 text-xs text-[var(--syb-ink-2)]"
      >
        <strong className="font-semibold text-[var(--syb-ink)]">A link filled in this request.</strong> Check what it
        allows below. Nothing is signed until you authorize it.
      </div>
    );
  }
  return null;
}
