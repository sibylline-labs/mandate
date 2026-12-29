/**
 * Verbatim quotes from the two specifications, pinned to the commits their
 * release tags point at, with line-anchored permalinks.
 */

import type { Citation } from "./types.js";

export const AP2_COMMIT = "b4587ac1d055888a73b4b21750973cffba961793";
export const VI_COMMIT = "1dc3d4189512041fb3d0f8348fe100dfe25ced91";

const ap2 = (path: string, lines: string, section: string, quote: string): Citation => ({
  source: `AP2 v0.2.0 ${path}`,
  section,
  quote,
  url: `https://github.com/google-agentic-commerce/AP2/blob/${AP2_COMMIT}/${path}#${lines}`,
});

const vi = (path: string, lines: string, section: string, quote: string): Citation => ({
  source: `Verifiable Intent v0.1.0 ${path}`,
  section,
  quote,
  url: `https://github.com/agent-intent/verifiable-intent/blob/${VI_COMMIT}/${path}#${lines}`,
});

const SHOPPER = "code/samples/python/src/roles/shopping_agent_v2/shopping_agent";

export const CITATIONS = {
  viNoCnfInL3: vi(
    "spec/credential-format.md",
    "L297",
    "4.6 cnf Claim Presence Rules",
    "MUST NOT contain `cnf`. Terminal delegation — no further key binding is permitted.",
  ),
  viRejectCnfInL3: vi(
    "spec/credential-format.md",
    "L402",
    "5.7 Processing Rules, L3 Verification",
    "Verifiers MUST reject any L3 payload containing a `cnf` claim.",
  ),
  ap2DelegationOutOfScope: ap2(
    "docs/ap2/specification.md",
    "L256-L260",
    "Agent-to-Agent Delegation",
    "Conceptually, it is possible to use this protocol to support delegation of Mandates from one Shopping Agent to another. This is outside the scope of the current specification.",
  ),
  viPermissiveDefault: vi(
    "spec/constraints.md",
    "L877",
    "5.4 Strictness Modes",
    "Verifiers MUST support both modes. The default mode MUST be PERMISSIVE.",
  ),
  viSilentSkip: vi(
    "spec/security-model.md",
    "L353",
    "6.5 PERMISSIVE Mode Default",
    "The default strictness mode for constraint validation is PERMISSIVE, which silently skips unknown constraint types",
  ),
  viExampleDefaultCall: vi(
    "examples/autonomous_flow.py",
    "L379",
    "Reference example, payment network role",
    "constraint_result = check_constraints(payment_constraints, fulfillment)",
  ),
  viNoRevocation: vi(
    "spec/security-model.md",
    "L319",
    "6.1 Revocation",
    "VI v0.1 does not define a credential-layer revocation protocol.",
  ),
  ap2ManagementOutOfScope: ap2(
    "docs/ap2/implementation_considerations.md",
    "L136-L139",
    "Mandate Management",
    "In the case of external Trusted Surfaces it could make sense to allow for management of delegated Mandates but that is outside the scope of this specification.",
  ),
  ap2PromptGuard: ap2(
    `${SHOPPER}/prompts/purchase_agent.md`,
    "L9",
    "Reference shopping agent, purchase prompt",
    "Do not purchase unless **available** is true and **meets_constraints** is true.",
  ),
  ap2Signer: ap2(
    `${SHOPPER}/mandate_tools.py`,
    "L761-L836",
    "Reference shopping agent, create_payment_presentation",
    "payment_amount=Amount(amount=amount_cents, currency=currency),",
  ),
  ap2BudgetEvaluation: ap2(
    "docs/ap2/payment_mandate.md",
    "L204-L208",
    "Budget",
    "After approval, the amount MUST be added to the accumulated total for future evaluation.",
  ),
  viBudgetCheck: vi(
    "spec/security-model.md",
    "L195-L206",
    "4.2 Cross-Merchant Replay and Budget Enforcement",
    "Record the authorized amount and increment occurrence count.",
  ),
} as const satisfies Readonly<Record<string, Citation>>;
