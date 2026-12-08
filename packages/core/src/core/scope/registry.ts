/**
 * Built-in Mandate v1 verb registries.
 *
 * - `CORE_MANDATE_REGISTRY`: general open-standard agent, browser, HTTP, CLI/exec,
 *   file, and git verbs (`exec:run`, `tool:call`, `http:request`, `file:write`,
 *   `git:push`, `browser:act`).
 * - `GOVERNANCE_MANDATE_REGISTRY`: workflow, review, role, secret, and deployment
 *   governance preset verbs for drop-in interoperability with Mandate authorities.
 * - `MANDATE_REGISTRY`: full backwards-compatible union of both registries.
 */

import type { MandateParamSpec, MandateRegistry, MandateRegistryEntry } from "./registry-schema.js";

const refRequired = { type: "ref", required: true } as const satisfies MandateParamSpec;
const refOptional = { type: "ref", required: false } as const satisfies MandateParamSpec;
const token = { type: "enum", required: true } as const satisfies MandateParamSpec;
const optionalToken = { type: "enum", required: false } as const satisfies MandateParamSpec;

type VerbFields = Pick<MandateRegistryEntry, "params" | "template"> &
  Partial<Omit<MandateRegistryEntry, "params" | "template">>;

const verb = (fields: VerbFields): MandateRegistryEntry => ({
  role_eligible: false,
  enforcement_locus: "server",
  move_grace: null,
  internal: false,
  defaults: {},
  ...fields,
});

const localVerb = (fields: VerbFields): MandateRegistryEntry =>
  verb({ enforcement_locus: "client_hook", internal: true, ...fields });

const TPM_V1 = ["gate:skip", "work:admin"] as const;
const TPM_V2 = [...TPM_V1, "gate:waive_evidence"] as const;
const TPM_V3 = [...TPM_V2, "gate:lower_impact"] as const;

/** General-purpose open-standard agent, browser, HTTP, exec, tool, file, and git verbs. */
export const CORE_MANDATE_REGISTRY: MandateRegistry = {
  "exec:run": verb({
    params: {
      argv_sha256: token,
      cmd: optionalToken,
      cwd: refOptional,
      env: optionalToken,
      work_ref: refOptional,
    },
    role_eligible: true,
    template: "Execute pinned command {argv_sha256}",
  }),
  "tool:call": verb({
    params: {
      tool: token,
      resource: refOptional,
      max_amount: { type: "int", required: false, min: 0, max: Number.MAX_SAFE_INTEGER },
      window: { type: "timestamp", required: false },
      work_ref: refOptional,
    },
    role_eligible: true,
    template: "Invoke tool {tool}",
  }),
  "http:request": verb({
    params: {
      target: refRequired,
      methods: { type: "set", required: false, values: ["DELETE", "GET", "HEAD", "PATCH", "POST", "PUT"] },
      window: { type: "timestamp", required: false },
    },
    template: "Send HTTP request to {target}",
  }),
  "file:write": verb({
    params: {
      path: refRequired,
      max_bytes: { type: "int", required: false, min: 0, max: Number.MAX_SAFE_INTEGER },
    },
    template: "Write files under {path}",
  }),
  "git:push": verb({
    params: {
      repo: refRequired,
      branch: optionalToken,
    },
    enforcement_locus: "ci_ruleset",
    template: "Push commits to {repo}",
  }),
  "browser:act": localVerb({
    params: { origin: token, ops: { type: "level", required: true, values: ["read", "write"] }, work_ref: refOptional },
    role_eligible: true,
    template: "Let a browser agent {ops} on {origin}",
  }),
};

/** Workflow, review, role delegation, secret, and deployment governance preset verbs. */
export const GOVERNANCE_MANDATE_REGISTRY: MandateRegistry = {
  // Governance, review, and delegation verbs
  "gate:skip": verb({
    params: { gate: token, work_ref: refRequired },
    role_eligible: true,
    template: "Skip the {gate} gate on {work_ref}",
  }),
  "gate:waive_evidence": verb({
    params: { requirement: token, work_ref: refRequired },
    role_eligible: true,
    template: "Waive the {requirement} evidence on {work_ref}",
  }),
  "gate:lower_impact": verb({
    params: { impact: { type: "enum", required: true, values: ["U0", "U1", "U2", "U3"] }, work_ref: refRequired },
    role_eligible: true,
    template: "Lower the user-impact class of {work_ref} to {impact}",
  }),
  "door:signoff": verb({
    params: { door: token, work_ref: refRequired },
    template: "Sign off the {door} one-way door on {work_ref}",
  }),
  "review:endorse": verb({
    params: { finding: token, work_ref: refRequired },
    template: "Endorse or refute review finding {finding} on {work_ref}",
  }),
  "work:admin": verb({
    params: { work_ref: refRequired },
    role_eligible: true,
    move_grace: 3600,
    template: "Do rote admin on {work_ref}",
  }),
  "signer:grant": verb({
    params: { kind: { type: "enum", required: true, values: ["owner", "admin", "auditor"] } },
    direct_root_only: true,
    template: "Grant {kind} signing rights",
  }),
  "registry:widen": verb({
    params: {
      role: token,
      version: { type: "int", required: true, min: 1, max: 1000 },
      apply_to_live: { type: "int", required: true, min: 0, max: 86_400 },
    },
    direct_root_only: true,
    template: "Widen role {role} to version {version}, upgrading live mandates signed in the last {apply_to_live} seconds",
  }),
  "org:configure": verb({
    params: { surface: { type: "enum", required: true, values: ["gates", "mandate"] } },
    direct_root_only: true,
    template: "Change the {surface} org policy",
  }),
  "role:tpm": verb({
    params: { work_ref: refRequired },
    defaults: { exp_seconds: 86_400, max_depth: 3 },
    role: { versions: { "1": TPM_V1, "2": TPM_V2, "3": TPM_V3 } },
    template: "Act as TPM (role version {version}) on {work_ref}",
  }),

  // Operational and client-hook verbs
  "surface:widen": localVerb({ params: { surface: token, work_ref: refRequired }, role_eligible: true, template: "Widen the {surface} surface on {work_ref}" }),
  "surface:lock": localVerb({ params: { surface: token, work_ref: refRequired }, role_eligible: true, template: "Lock the {surface} surface on {work_ref}" }),
  "surface:unlock": localVerb({ params: { surface: token, work_ref: refRequired }, role_eligible: true, template: "Unlock the {surface} surface on {work_ref}" }),
  "skill:edit": localVerb({ params: { skill: { type: "set", required: true } }, template: "Edit the skills {skill}" }),
  "doctrine:activate": localVerb({ params: { posture: token }, template: "Activate the {posture} doctrine posture" }),
  "merge:pr": verb({ params: { repo: token, pr: token }, enforcement_locus: "ci_ruleset", template: "Merge pull request {repo}#{pr}" }),
  "secret:use": localVerb({
    params: { key: token, env: token, sha256: token, recipe: optionalToken, argv_sha256: optionalToken },
    exactly_one_of: [["recipe", "argv_sha256"]],
    template: "Use secret {key} ({sha256}) in {env} without revealing it",
  }),
  "secret:read": verb({
    params: { key: token, env: token, sha256: token },
    direct_root_only: true,
    defaults: { exp_seconds: 900, max_depth: 0, max_uses: 1 },
    template: "Reveal secret {key} ({sha256}) in {env}",
  }),
  "secret:write": localVerb({ params: { key: token, env: token }, template: "Write secret {key} in {env}" }),
  "deploy:prod": verb({
    params: { service: token, window: { type: "timestamp", required: false } },
    enforcement_locus: "ci_ruleset",
    template: "Deploy {service} to production",
  }),
  "ruleset:edit": verb({ params: { repo: token }, enforcement_locus: "ci_ruleset", template: "Edit the {repo} rulesets" }),
};

/** Combined default Mandate v1 registry (`CORE_MANDATE_REGISTRY` + `GOVERNANCE_MANDATE_REGISTRY`). */
export const MANDATE_REGISTRY: MandateRegistry = {
  ...CORE_MANDATE_REGISTRY,
  ...GOVERNANCE_MANDATE_REGISTRY,
};
