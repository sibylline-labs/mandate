import { describe, expect, test } from "bun:test";
import {
  canonicalScope,
  checkMandateRegistry,
  CORE_MANDATE_REGISTRY,
  formatMandateHandle,
  generateMandateClaimToken,
  generateMandateHandleSecret,
  GOVERNANCE_MANDATE_REGISTRY,
  hashMandateClaimToken,
  MANDATE_REGISTRY,
  parseMandateHandle,
  parseRef,
  parseScope,
  presentMandateHandle,
  printScope,
  refContains,
  type MandateRegistry,
} from "../packages/core/src/core/scope/index.js";

describe("scope grammar, refs, handles, and registry", () => {
  // admits: algorithmic: scope parser enforces dual scheme, key sorting, 512-char/16-param bounds, no wildcards, and bearer rejection.
  test("parseScope/printScope handles mandate: and sr:us:mandate: schemes, sorts params, and rejects wildcards, over-limits, and bearers", () => {
    const unsorted = "mandate:gate:skip?work_ref=linear:ABC-12&gate=plan-review";
    const canon = canonicalScope(unsorted);
    expect(canon).toBe("mandate:gate:skip?gate=plan-review&work_ref=linear:ABC-12");

    const legacy = "sr:us:mandate:gate:skip?work_ref=linear:ABC-12&gate=plan-review";
    expect(canonicalScope(legacy)).toBe("sr:us:mandate:gate:skip?gate=plan-review&work_ref=linear:ABC-12");
    expect(canonicalScope(legacy, "mandate")).toBe("mandate:gate:skip?gate=plan-review&work_ref=linear:ABC-12");

    const parsed = parseScope(canon);
    expect(parsed).not.toBeNull();
    expect(printScope(parsed!)).toBe(canon!);

    // Reject wildcards, duplicate keys, >16 params, >512 chars, bearer substrings
    expect(parseScope("mandate:gate:skip?gate=*")).toBeNull();
    expect(parseScope("mandate:gate:skip?gate=a&gate=b")).toBeNull();
    const tooMany = Array.from({ length: 17 }, (_, i) => `k${i}=v`).join("&");
    expect(parseScope(`mandate:gate:skip?${tooMany}`)).toBeNull();
    expect(parseScope(`mandate:gate:skip?gate=${"a".repeat(500)}`)).toBeNull();
    const fakeBearer = "mnd" + "_01J00000000000000000000000_" + "a".repeat(43);
    expect(parseScope(`mandate:gate:skip?gate=${fakeBearer}`)).toBeNull();
    expect(parseScope(`mandate:gate:skip?gate=${"MCT" + "_abc"}`)).toBeNull();
  });

  // admits: algorithmic: ref containment checks segment boundaries, traversal rejection, and cross-provider isolation.
  test("refContains supports linear, github, url, path, and custom oracle without prefix confusion", () => {
    expect(refContains("github:acme", "github:acme/repo")).toBe(true);
    expect(refContains("github:acme/repo", "github:acme/repo/pull/42")).toBe(true);
    expect(refContains("github:acme/repo", "github:acme/repo2")).toBe(false);
    expect(refContains("github:acme/repo", "github:acme")).toBe(false);

    expect(refContains("url:api.example.com/v1", "url:api.example.com/v1/users")).toBe(true);
    expect(refContains("url:api.example.com/v1", "url:api.example.com/v10")).toBe(false);
    expect(parseRef("url:api.example.com/v1/../admin")).toBeNull();

    expect(refContains("path:src/core", "path:src/core/scope.ts")).toBe(true);
    expect(refContains("path:src/core", "path:src/core2/scope.ts")).toBe(false);
    expect(parseRef("path:src/../etc/passwd")).toBeNull();

    // Linear requires oracle for distinct refs and respects rank
    expect(refContains("linear:project/alpha", "linear:ABC-10")).toBe(false);
    expect(refContains("linear:project/alpha", "linear:ABC-10", () => true)).toBe(true);
    expect(refContains("linear:ABC-10", "linear:project/alpha", () => true)).toBe(false);

    // Cross-provider always fails closed even with permissive oracle
    expect(refContains("github:acme/repo", "path:acme/repo", () => true)).toBe(false);

    // Custom provider delegates distinct refs to oracle
    expect(refContains("jira:ENG", "jira:ENG/123", (p, c) => c.id.startsWith(`${p.id}/`))).toBe(true);
    expect(refContains("jira:ENG", "jira:OPS/123", (p, c) => c.id.startsWith(`${p.id}/`))).toBe(false);
  });

  // admits: algorithmic: handle and claim token codecs round-trip and fail closed without leaking secrets.
  test("handle and claim token format, parse, and hash round-trip cleanly", async () => {
    const org = "01J00000000000000000000000";
    const secret = generateMandateHandleSecret();
    const handle = formatMandateHandle(org, secret);
    const parsed = parseMandateHandle(handle);
    expect(parsed).toEqual({ orgId: org, secret });

    const presented = await presentMandateHandle(handle);
    expect(presented?.claimedOrgId).toBe(org);
    expect(presented?.handleHash.length).toBe(64);
    expect(await presentMandateHandle("not-a-handle")).toBeNull();

    const claim = generateMandateClaimToken();
    const hash = await hashMandateClaimToken(claim);
    expect(hash?.length).toBe(64);
    expect(await hashMandateClaimToken("bad")).toBeNull();
  });

  // admits: algorithmic: registry validator catches structural cross-field violations TS types cannot express.
  test("built-in MANDATE_REGISTRY passes checkMandateRegistry and invalid registries report diagnostics", () => {
    expect(checkMandateRegistry(MANDATE_REGISTRY)).toEqual([]);

    const broken: MandateRegistry = {
      "demo:bad": {
        params: { count: { type: "int", required: true, min: 10, max: 5 } },
        role_eligible: true,
        enforcement_locus: "client_hook",
        move_grace: 60,
        internal: false,
        defaults: {},
        template: "Missing placeholder and bad {ghost}",
      },
    };
    const problems = checkMandateRegistry(broken);
    expect(problems.length).toBeGreaterThanOrEqual(5);
  });

  // admits: algorithmic: verifies disjoint split, independent checkMandateRegistry validity, and exact union equality with MANDATE_REGISTRY.
  test("CORE_MANDATE_REGISTRY and GOVERNANCE_MANDATE_REGISTRY are disjoint, independently valid, and union to MANDATE_REGISTRY", () => {
    expect(checkMandateRegistry(CORE_MANDATE_REGISTRY)).toEqual([]);
    expect(checkMandateRegistry(GOVERNANCE_MANDATE_REGISTRY)).toEqual([]);

    const coreKeys = Object.keys(CORE_MANDATE_REGISTRY).sort();
    const govKeys = Object.keys(GOVERNANCE_MANDATE_REGISTRY).sort();
    expect(coreKeys).toEqual(["browser:act", "exec:run", "file:write", "git:push", "http:request", "tool:call"]);
    const overlap = coreKeys.filter((k) => Object.hasOwn(GOVERNANCE_MANDATE_REGISTRY, k));
    expect(overlap).toEqual([]);
    expect(Object.keys(MANDATE_REGISTRY).sort()).toEqual([...coreKeys, ...govKeys].sort());
  });
});
