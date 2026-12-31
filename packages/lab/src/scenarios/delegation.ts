/** Scenarios about who holds authority: sub-delegation and revocation. */

import { attenuateOfflineProof, createMemoryAuthority, rootRequestDigest } from "@sibylline-labs/mandate";
import { PAYMENT_MANDATE_REGISTRY } from "@sibylline-labs/mandate-payments";
import { CITATIONS } from "../citations.js";
import { signViL2, signViL3, verifyViChain } from "../models/upstream.js";
import { LabError, type ScenarioResult } from "../types.js";
import { NOW, offlineOptions, pounds, rootRequest, spend, step, verifySpend, type World } from "../world.js";

const CAP = 50_000;
const TASK_LIMIT = 2_000;
const TASK_SPEND = 1_800;
const OVERREACH = 48_000;

export async function multiHopDelegation({ passkey, user, agent, subAgent }: World): Promise<ScenarioResult> {
  const l2 = await signViL2(
    { exp: NOW + 86_400, cnf: { jwk: agent.jwk }, constraints: [{ type: "payment.amount", max: CAP }] },
    user.keys.privateKey,
  );
  const delegated = await verifyViChain(
    l2,
    await signViL3(l2, TASK_LIMIT, agent.keys.privateKey, { cnf: { jwk: subAgent.jwk } }),
    user.jwk,
    NOW,
  );
  const direct = await verifyViChain(l2, await signViL3(l2, TASK_SPEND, agent.keys.privateKey), user.jwk, NOW);
  const lentKey = agent.keys.privateKey;
  const lent = await verifyViChain(l2, await signViL3(l2, OVERREACH, lentKey), user.jwk, NOW);

  const root = await passkey.signRootProof(rootRequest([spend(CAP)], agent));
  const hop1 = await attenuateOfflineProof(
    root,
    agent.keys.privateKey,
    { scopes: [spend(TASK_LIMIT)], cnf: { jwk: subAgent.jwk } },
    offlineOptions({ passkey }),
  );
  if (!hop1.ok) throw new LabError("lab_scenario_failed", `Mandate refused a valid first hop: ${hop1.code}`);
  const hop2 = await attenuateOfflineProof(hop1.proof, subAgent.keys.privateKey, { scopes: [spend(TASK_SPEND)] }, offlineOptions({ passkey }));
  if (!hop2.ok) throw new LabError("lab_scenario_failed", `Mandate refused a valid second hop: ${hop2.code}`);
  const inTask = await verifySpend({ passkey }, hop2.proof, TASK_SPEND);
  const overreach = await verifySpend({ passkey }, hop1.proof, OVERREACH);
  const widened = await attenuateOfflineProof(hop1.proof, subAgent.keys.privateKey, { scopes: [spend(OVERREACH)] }, offlineOptions({ passkey }));
  const widenedCode = widened.ok ? "ok" : widened.code;

  return {
    id: "multi-hop-delegation",
    title: "An agent cannot hand a sub-agent a smaller budget",
    target: "Verifiable Intent v0.1",
    finding:
      "L3 is terminal, so an orchestrator has no in-protocol way to give a sub-agent a narrower limit. If it lends its key instead, the sub-agent holds the whole budget.",
    citations: [CITATIONS.viNoCnfInL3, CITATIONS.viRejectCnfInL3, CITATIONS.ap2DelegationOutOfScope],
    concessions: [
      "Single-hop cnf delegation, user to agent, works in both protocols. The lab verifies one such purchase first.",
      "L3 is not a replayable bearer: each L3 is signed per transaction and bound to a nonce and an audience. The gap is delegation depth, not replay.",
      "Rejecting cnf in L3 is deliberate: it stops an agent passing authority to third parties. Lending the key is this lab's assumption about what integrators do, not something the spec suggests.",
      "AP2 v0.2 does not prohibit agent-to-agent delegation. It leaves it out of scope, and its SDK's low-level chain verifier can walk more than one cnf hop.",
      "Delegating bounded capabilities is not a Mandate invention. ERC-7710 (created 2024-05-20) standardises redeeming delegations for smart contract accounts and lists a reference implementation with caveats and revocation.",
    ],
    upstream: {
      exploited: direct.accepted && !delegated.accepted && lent.accepted,
      exposedMinor: lent.accepted ? lent.amountMinor : 0,
      reach: "accepted by the verifier",
      steps: [
        step("agent", `buys for ${pounds(TASK_SPEND)} with its own key`, direct.accepted ? "ok" : "refused", "single hop verifies"),
        step(
          "agent",
          `signs an L3 with cnf for a sub-agent limited to ${pounds(TASK_LIMIT)}`,
          delegated.accepted ? "ok" : "refused",
          delegated.accepted ? "accepted" : delegated.reason,
        ),
        step(
          "sub-agent",
          `buys for ${pounds(OVERREACH)} with the agent's lent key`,
          lent.accepted ? "exploited" : "refused",
          lent.accepted ? `accepted: within the ${pounds(CAP)} cap, over the ${pounds(TASK_LIMIT)} task` : lent.reason,
        ),
      ],
    },
    mandate: {
      blocked: inTask === "ok" && overreach !== "ok" && !widened.ok,
      exposedMinor: overreach === "ok" ? OVERREACH : 0,
      codes: [overreach, widenedCode],
      steps: [
        step("sub-agent", `buys for ${pounds(TASK_SPEND)} on a two-hop chain`, inTask === "ok" ? "ok" : "refused", inTask),
        step("sub-agent", `buys for ${pounds(OVERREACH)}`, overreach === "ok" ? "exploited" : "refused", overreach),
        step("sub-agent", `signs itself a ${pounds(OVERREACH)} link`, widened.ok ? "exploited" : "refused", widenedCode),
      ],
    },
  };
}

const CHECKOUT = 30_000;

export async function midCheckoutRevocation({ passkey, user, agent }: World): Promise<ScenarioResult> {
  const l2 = await signViL2(
    { exp: NOW + 86_400, cnf: { jwk: agent.jwk }, constraints: [{ type: "payment.amount", max: CAP }] },
    user.keys.privateKey,
  );
  const afterChange = await verifyViChain(l2, await signViL3(l2, CHECKOUT, agent.keys.privateKey), user.jwk, NOW + 90);

  let clock = NOW;
  const authority = createMemoryAuthority({ now: () => clock, registry: PAYMENT_MANDATE_REGISTRY });
  authority.registerPasskey(passkey.credentialId, passkey.publicKeyJwk);
  const request = rootRequest([spend(CAP)], agent);
  const minted = await authority.mintRoot({
    request,
    assertion: await passkey.signChallengeContract(await rootRequestDigest(request)),
  });
  if (minted._tag !== "minted") throw new LabError("lab_scenario_failed", `Mandate refused a valid root: ${minted.code}`);
  const use = () => authority.use({ handle: minted.handle, session: "checkout-session", scope: spend(CHECKOUT) });
  const before = await use();
  clock = NOW + 60;
  await authority.revoke(minted.mandate_id);
  clock = NOW + 90;
  const after = await use();
  const afterCode = after._tag === "refused" ? after.code : "ok";

  return {
    id: "mid-checkout-revocation",
    title: "The user changes their mind and the credential does not notice",
    target: "Verifiable Intent v0.1, AP2 v0.2",
    finding:
      "Neither spec defines a way for the user to revoke a delegated mandate that a verifier would see. A purchase signed 30 seconds after the user withdraws consent still verifies.",
    citations: [CITATIONS.viNoRevocation, CITATIONS.ap2ManagementOutOfScope],
    concessions: [
      "Verifiable Intent states this gap itself, lists candidate fixes and puts credential status on its roadmap.",
      "An issuer can remove its signing key, which invalidates every credential signed with it, not one user's mandate.",
      "Card cancellation, account blocks and issuer declines still apply. The AP2 sample can also revoke a payment token once it has been issued.",
      "Mandate's offline Tier 1 proofs have the same limit until they expire. This result needs the Tier 2 online authority, shown here as the in-memory reference implementation.",
    ],
    upstream: {
      exploited: afterChange.accepted,
      exposedMinor: afterChange.accepted ? afterChange.amountMinor : 0,
      reach: "accepted by the verifier",
      steps: [
        step("user", "signs a 24-hour mandate at T+0s", "ok", `cap ${pounds(CAP)}`),
        step("user", "withdraws consent at T+60s", "refused", "no protocol message carries this to a verifier"),
        step(
          "agent",
          `buys for ${pounds(CHECKOUT)} at T+90s`,
          afterChange.accepted ? "exploited" : "refused",
          afterChange.accepted ? "accepted: signatures, expiry and constraints all pass" : afterChange.reason,
        ),
      ],
    },
    mandate: {
      blocked: before._tag === "granted" && after._tag === "refused",
      exposedMinor: after._tag === "granted" ? CHECKOUT : 0,
      codes: [afterCode],
      steps: [
        step("agent", `buys for ${pounds(CHECKOUT)} at T+0s`, before._tag === "granted" ? "ok" : "refused", before._tag),
        step("user", "revokes the root at T+60s", "ok", "the authority marks the root and its descendants revoked"),
        step("agent", `buys for ${pounds(CHECKOUT)} at T+90s`, after._tag === "granted" ? "exploited" : "refused", afterCode),
      ],
    },
  };
}
