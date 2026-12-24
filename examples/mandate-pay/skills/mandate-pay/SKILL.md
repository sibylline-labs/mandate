---
name: mandate-pay
description: Use Mandate Pay for passkey-authorized compound data-read (brief:read) and agentic spend (payments:spend) across Crossmint Agent Checkouts and AgentCard v2.
---

# Mandate Pay Operating Contract

1. **Always check live state first:**
   Call `tools["mandate-pay"].status({})` (or the deployed app's namespace) before attempting any brief read or payment action. Check `activeBuyerId`, `crossmintLinked`, `agentcardLinked`, and `activeMandates` (filtering out revoked or exhausted entries).

2. **Never ask for card numbers, CVCs, or passwords in chat:**
   Direct the user to the active **Mandate Pay** UI in Executor (`http://mandate-pay.localhost:<port>` locally or `https://<app-slug>.<org>.executor.website` on Executor Cloud — never hardcode an organization URL):
   - To authorize or attenuate a Mandate with Touch ID: open the **Authorize** tab. To ask for a specific scope, send the UI URL with `/?scope=<URL-encoded scope>` (repeat `scope` for several). The link only fills in the form; the user still reviews and signs it. If another app's `requestAuthority` returned a `signUrl`, send that link as it is.
   - To save cards, complete CVC recollection, or manage Crossmint / AgentCard rails: open the **Cards & Vault** tab (`<CrossmintPaymentMethodManagement>`).
   - To answer protected merchant fields (`handling: "protected"`) or approve 3DS/card-network allowance verification: open the **Live Checkout** tab (`<CrossmintProtectedInput>` / `<OrderIntentVerification>`).

3. **Respect fail-closed Mandate denials:**
   If `brief.read`, `crossmint.checkoutStart`, `crossmint.checkoutPay`, or `agentcard.issueCard` returns `ok: false` with `not_covered`, `cap_exceeded`, `revoked`, or `invalid_signature`, **stop immediately** — do not retry with a wider scope or fabricate a bypass. Ask the user to sign a matching Mandate in the UI.
