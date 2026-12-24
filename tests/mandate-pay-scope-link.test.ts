import { describe, expect, test } from "bun:test";
import { draftFromScopeLink, parseScopeLink } from "../examples/mandate-pay/ui/scope-link.js";

const SPEND = "mandate:payments:spend?currency=GBP&max=2000";
const BRIEF = "mandate:brief:read?topic=topic:travel";
const link = (...scopes: string[]) => `?${scopes.map((s) => `scope=${encodeURIComponent(s)}`).join("&")}`;

describe("mandate-pay signing links", () => {
  // admits: boundary-io: the page query is written by anyone; pins that valid scopes arrive whole, canonical and once.
  test("valid scopes prefill the form in canonical form with a single use", () => {
    const parsed = parseScopeLink(link("mandate:payments:spend?max=2000&currency=GBP", BRIEF, SPEND));
    expect(parsed).toEqual({ _tag: "prefilled", scopes: [SPEND, BRIEF] });
    expect(draftFromScopeLink(parsed)).toMatchObject({ scopes: [SPEND, BRIEF], maxUses: "1" });
  });

  // admits: boundary-io: pins fail-closed parsing of hostile links; a partial prefill or an echoed value would reach the signer.
  test.each([
    ["one bad scope among good ones", link(SPEND, "mandate:payments:spend?currency=GBP&max=0")],
    ["a verb outside this app's registry", link("mandate:refund:issue?amount_cents=2500&currencies=USD")],
    ["a wildcard", link("mandate:payments:spend?currency=*&max=2000")],
    ["a line break hiding a second scope", link(`${BRIEF}\n${SPEND}`)],
    ["a bearer handle", link("mandate:brief:read?topic=mnd_secret")],
    ["an empty value", "?scope="],
    ["more scopes than a Mandate can hold", link(...Array.from({ length: 17 }, (_, i) => `mandate:brief:read?topic=topic:t${i}`))],
    ["an unencoded scope", `?scope=${BRIEF}&max=1`],
  ])("refuses the whole link for %s", (_name, search) => {
    const parsed = parseScopeLink(search);
    expect(parsed._tag).toBe("refused");
    expect(JSON.stringify(parsed)).not.toMatch(/mandate:|mnd_/);
    expect(draftFromScopeLink(parsed).scopes).toEqual([]);
  });

  // admits: algorithmic: pins that an ordinary visit, or a host's own query parameters, never count as a request.
  test("a page without a scope parameter keeps the default preset", () => {
    expect(parseScopeLink("?utm=a?b")).toEqual({ _tag: "none" });
    expect(draftFromScopeLink({ _tag: "none" }).scopes.length).toBeGreaterThan(0);
  });
});
