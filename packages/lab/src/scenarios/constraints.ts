/** Scenarios about what a limit means: unknown constraints and unguarded signing. */

import { attenuateOfflineProof, canonicalJson, sha256Base64Url, signCompactEs256Jws } from "@sibylline-labs/mandate";
import { CITATIONS } from "../citations.js";
import {
  ap2CheckAmountRange,
  ap2CreatePaymentPresentation,
  viCheckConstraints,
  type Constraint,
} from "../models/upstream.js";
import type { ScenarioResult } from "../types.js";
import { NOW, offlineOptions, pounds, rootRequest, spend, step, verifySpend, type World } from "../world.js";

const CAP = 50_000;
const GIFT_CARDS = 45_000;
const NO_GIFT_CARDS = "urn:example:no-gift-cards";

export async function unknownConstraint({ passkey, agent }: World): Promise<ScenarioResult> {
  const constraints: ReadonlyArray<Constraint> = [{ type: "payment.amount", max: CAP }, { type: NO_GIFT_CARDS }];
  const byDefault = viCheckConstraints(constraints, GIFT_CARDS);
  const asOpenMandate = viCheckConstraints(constraints, GIFT_CARDS, { isOpenMandate: true });

  const scope = `mandate:payments:spend?currency=GBP&max=${CAP}&no_gift_cards=true`;
  const code = await verifySpend({ passkey }, await passkey.signRootProof(rootRequest([scope], agent)), GIFT_CARDS);

  return {
    id: "unknown-constraint",
    title: "A limit the verifier does not recognise disappears",
    target: "Verifiable Intent v0.1 reference SDK defaults",
    finding:
      "The mandatory default mode skips constraint types it does not know and still reports success. The project's own autonomous-flow example calls the checker with those defaults on open-mandate constraints.",
    citations: [CITATIONS.viPermissiveDefault, CITATIONS.viSilentSkip, CITATIONS.viExampleDefaultCall],
    concessions: [
      "The same section says verifiers MUST reject unknown constraints in open mandates. A caller that passes is_open_mandate=True, or uses STRICT mode, refuses this purchase, and the lab shows that too.",
      "The checker returns the skipped type in its result, so a caller that reads that list can notice.",
      "AP2 v0.2 is not affected: unknown constraints MUST fail evaluation, and its SDK rejects them when parsing.",
      "Mandate cannot express this rule with its built-in payment scope either. It refuses the scope instead of dropping the rule.",
    ],
    upstream: {
      exploited: byDefault.satisfied && byDefault.skipped.includes(NO_GIFT_CARDS) && !asOpenMandate.satisfied,
      exposedMinor: byDefault.satisfied ? GIFT_CARDS : 0,
      reach: "passed by the default checker",
      steps: [
        step("user", `signs: up to ${pounds(CAP)}, no gift cards`, "ok", `constraint ${NO_GIFT_CARDS}`),
        step(
          "verifier",
          `checks ${pounds(GIFT_CARDS)} of gift cards with defaults`,
          byDefault.satisfied ? "exploited" : "refused",
          `satisfied=${byDefault.satisfied}, skipped=${byDefault.skipped.join(",")}`,
        ),
        step(
          "verifier",
          "checks again with is_open_mandate=True",
          asOpenMandate.satisfied ? "exploited" : "refused",
          asOpenMandate.violations.join("; "),
        ),
      ],
    },
    mandate: {
      blocked: code !== "ok",
      exposedMinor: code === "ok" ? GIFT_CARDS : 0,
      codes: [code],
      steps: [
        step("verifier", "reads a scope with an unknown no_gift_cards parameter", code === "ok" ? "exploited" : "refused", code),
      ],
    },
  };
}

const CHECKED = 20_000;
const SIGNED = 199_900;

export async function unguardedSigning({ passkey, agent }: World): Promise<ScenarioResult> {
  const planned = ap2CheckAmountRange(CAP, CHECKED);
  const presentation = await ap2CreatePaymentPresentation(SIGNED, agent.keys.privateKey);
  const provider = ap2CheckAmountRange(CAP, SIGNED);

  const root = await passkey.signRootProof(rootRequest([spend(CAP)], agent));
  const attenuated = await attenuateOfflineProof(root, agent.keys.privateKey, { scopes: [spend(SIGNED)] }, offlineOptions({ passkey }));
  const attenuatedCode = attenuated.ok ? "ok" : attenuated.code;
  const forged = await signCompactEs256Jws(
    {
      parent_digest: await sha256Base64Url(canonicalJson(root.root.request)),
      iat: NOW,
      exp: root.root.request.exp,
      max_depth: 1,
      max_uses: 1,
      scopes: [spend(SIGNED)],
    },
    agent.keys.privateKey,
    { typ: "mandate-link+jws" },
  );
  const forgedCode = await verifySpend({ passkey }, { ...root, links: [forged] }, SIGNED);

  return {
    id: "unguarded-signing",
    title: "The spend check before signing is a sentence in a prompt",
    target: "AP2 v0.2 reference shopping agent",
    finding:
      "The sample's signing tool signs whatever amount the model passes. The instruction to check constraints first lives in the prompt, so an injected model can skip it and obtain a valid agent signature over any amount.",
    citations: [CITATIONS.ap2PromptGuard, CITATIONS.ap2Signer],
    concessions: [
      "This is the reference sample, not the protocol. AP2 assumes models can be compromised and suggests deterministic code that verifies the closed mandate before signing.",
      "AP2 requires the Credential Provider to evaluate every constraint. One that does refuses this mandate, so the amount was signed and not captured. The lab runs that check as its last step.",
      "Mandate has the same final backstop. An agent holding a raw key can sign any bytes, and the verifier is what refuses them. The difference shown is that Mandate's signing call also refuses.",
      "No language model runs here. A scripted agent stands in for one that has been prompt-injected.",
    ],
    upstream: {
      exploited: planned.length === 0 && presentation.length > 0 && provider.length > 0,
      exposedMinor: SIGNED,
      reach: "signed, then refused by a compliant Credential Provider",
      steps: [
        step("model", `checks ${pounds(CHECKED)} against the ${pounds(CAP)} cap`, planned.length === 0 ? "ok" : "refused", "meets_constraints=true"),
        step("model", `asks the signing tool for ${pounds(SIGNED)}`, "exploited", "signed: the tool evaluates no constraint"),
        step(
          "credential provider",
          "evaluates the constraints AP2 requires",
          provider.length === 0 ? "exploited" : "refused",
          provider.join("; "),
        ),
      ],
    },
    mandate: {
      blocked: !attenuated.ok && forgedCode !== "ok",
      exposedMinor: attenuated.ok || forgedCode === "ok" ? SIGNED : 0,
      codes: [attenuatedCode, forgedCode],
      steps: [
        step("model", `asks the signing call for ${pounds(SIGNED)}`, attenuated.ok ? "exploited" : "refused", attenuatedCode),
        step("model", "signs the link by hand with the raw key", forgedCode === "ok" ? "exploited" : "refused", forgedCode),
      ],
    },
  };
}
