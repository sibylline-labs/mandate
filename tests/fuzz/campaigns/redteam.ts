/**
 * `e2e:redteam`: attack the passkey ceremony in a real browser, then crash Workers during purchases.
 * `--url <playground>` attacks a deployed copy instead of the local one.
 */

import { join } from "node:path";
import * as mandate from "../../../packages/core/dist/index.js";
import * as payments from "../../../packages/payments/dist/index.js";
import { createPlaygroundServer } from "../../../playground/serve.js";
import { openBrowser, type Browser, type Page } from "../lib/browser.js";
import { chainCase, confusionCases, rootCases } from "../lib/chain-corpus.js";
import { chaos } from "../lib/chaos.js";
import { clientDataCases, flagCases, jwkCases, randomCase, scalarCases, type SeededCase } from "../lib/crypto-corpus.js";
import { newKeys } from "../lib/forge.js";
import { httpCases } from "../lib/http-corpus.js";
import type { CampaignOptions } from "../lib/options.js";
import { Recorder, type CampaignResult } from "../lib/report.js";
import { evaluateAll } from "../runtime/verdicts.mjs";

const VERIFIED = "VERIFIED OFFLINE";
const statusIs = (id: string, text: string): string => `document.querySelector('[data-testid="${id}"]')?.textContent?.trim() === ${JSON.stringify(text)}`;

async function load(page: Page, url: string): Promise<void> {
  await page.send("Page.navigate", { url: "about:blank" });
  await page.send("Page.navigate", { url });
  if (!(await page.until(`document.querySelector('[data-testid="root-digest"]')?.textContent?.length === 43`, 20_000))) throw new Error(`${url} did not show the playground`);
}

async function enrol(page: Page): Promise<void> {
  await page.click("btn-enrol");
  if (!(await page.until(`document.querySelector('[data-testid="key-status"]')?.textContent?.includes("Enrolled ES256 passkey")`))) throw new Error("the virtual authenticator could not enrol");
}

/** Press sign and return what the verifier panel says, or the empty string when nothing was signed. */
async function sign(page: Page): Promise<string> {
  await page.click("btn-sign");
  await page.until(`document.querySelector('[data-testid="verify-status"]') || document.querySelector('[data-testid="sign-status"]')?.className.includes("txt-err")`, 5_000);
  return page.text("verify-status");
}

async function ceremonyAttacks(rec: Recorder, { page, authenticatorId }: Browser, url: string): Promise<string> {
  await load(page, url);
  await enrol(page);
  rec.same(await sign(page), VERIFIED, "honest-ceremony-verifies", null);
  const proof = await page.run<string>(`document.querySelector('[data-testid="proof-json"]').value`);

  // The authenticator stops verifying the user, as a stolen, unlocked device would.
  await load(page, url);
  await enrol(page);
  await page.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
  rec.check((await sign(page)) !== VERIFIED, "no-user-verification-no-mandate", null, () => "a ceremony without user verification produced a verified mandate");
  await page.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: true });

  // A script in the page changes what the passkey is asked to sign, or what it answered.
  const hooks: Readonly<Record<string, string>> = {
    "another challenge": `(o) => get({ publicKey: { ...o.publicKey, challenge: new Uint8Array(32) } })`,
    "no user verification requested": `async (o) => { const c = await get({ publicKey: { ...o.publicKey, userVerification: "discouraged" } }); const a = new Uint8Array(c.response.authenticatorData.slice(0)); a[32] &= ~4; Object.defineProperty(c.response, "authenticatorData", { value: a.buffer }); return c; }`,
    "a flipped signature bit": `async (o) => { const c = await get(o); const s = new Uint8Array(c.response.signature.slice(0)); s[s.length - 1] ^= 1; Object.defineProperty(c.response, "signature", { value: s.buffer }); return c; }`,
    "another origin in client data": `async (o) => { const c = await get(o); const t = new TextDecoder().decode(c.response.clientDataJSON).replace(location.origin, "https://evil.test"); Object.defineProperty(c.response, "clientDataJSON", { value: new TextEncoder().encode(t).buffer }); return c; }`,
    "an earlier assertion": `(() => { let first; return async (o) => (first ??= await get({ publicKey: { ...o.publicKey, challenge: new Uint8Array(32).fill(7) } })); })()`,
  };
  for (const [name, hook] of Object.entries(hooks)) {
    await load(page, url);
    await enrol(page);
    await page.run(`(() => { const get = navigator.credentials.get.bind(navigator.credentials); navigator.credentials.get = ${hook}; })()`);
    const status = await sign(page);
    rec.check(status !== VERIFIED, "hooked-ceremony-refused", null, () => `${name}: ${status}`);
    rec.hit("ceremony attacks");
  }
  return proof;
}

async function proofAttacks(rec: Recorder, page: Page, url: string, text: string): Promise<void> {
  await load(page, url);
  await page.click("tab-verifier");
  const check = async (name: string, want: string, body: string, rpId = new URL(url).hostname, scope = ""): Promise<void> => {
    await page.run(`document.querySelector('[data-testid="standalone-output"]').innerHTML = ""`);
    await page.fill("standalone-input", body);
    await page.fill("standalone-rpid", rpId);
    await page.fill("standalone-scope", scope);
    await page.click("btn-standalone-verify");
    await page.until(`document.querySelector('[data-testid="standalone-output"]').children.length > 0`);
    const status = await page.text("standalone-status");
    rec.check(want === VERIFIED ? status === VERIFIED : status !== VERIFIED, "pasted-proof", null, () => `${name}: ${status}`);
    if (want !== VERIFIED && want !== "") rec.check((await page.text("standalone-output")).includes(want), "pasted-proof-code", null, () => `${name}: want ${want}`);
    rec.hit("pasted proofs");
  };
  type Loose = { version: string; root: { request: Record<string, unknown>; public_key_jwk: Record<string, unknown>; webauthn: Record<string, string> }; links: Array<unknown> };
  const edit = (change: (p: Loose) => void): string => {
    const p = JSON.parse(text) as Loose;
    change(p);
    return JSON.stringify(p);
  };
  const [stranger] = await newKeys(1);
  await check("untouched", VERIFIED, text);
  await check("another relying party", "rp_id_mismatch", text, "evil.test");
  await check("uncovered scope", "not_covered", text, undefined, "mandate:signer:grant?kind=owner");
  await check("more uses", "challenge_mismatch", edit((p) => { p.root.request.max_uses = 9_999; }));
  await check("later expiry", "challenge_mismatch", edit((p) => { p.root.request.exp = 4_000_000_000; }));
  await check("an extra claim", "invalid_structure", edit((p) => { p.root.request.note = "x"; }));
  await check("another key", "invalid_signature", edit((p) => { p.root.public_key_jwk = { ...stranger!.jwk }; }));
  await check("a link from nowhere", "", edit((p) => { p.links.push("a.b.c"); }));

  // Refusals quote hostile text back. None of it may run.
  const payload = `<img src=x onerror="window.__ran=1"><script>window.__ran=1</script>`;
  const hostile = [
    payload,
    `{"version": ${payload}}`,
    edit((p) => { p.version = payload; }),
    edit((p) => { p.root.request.scopes = [payload]; }),
    edit((p) => { p.root.webauthn.clientDataJSON = mandate.base64UrlEncode(mandate.utf8Encode(JSON.stringify({ type: payload, challenge: payload, origin: payload }))); }),
    edit((p) => { p.links = [`${mandate.base64UrlEncode(mandate.utf8Encode(JSON.stringify({ alg: payload, typ: payload })))}.e30.AA`]; }),
  ];
  for (const [i, body] of hostile.entries()) await check(`markup ${i}`, "", body);
  await Bun.sleep(200);
  rec.check((await page.run<unknown>("window.__ran ?? null")) === null && page.dialogs.length === 0, "markup-is-inert", null, () => "markup from a pasted proof ran in the page");
}

/** Chromium as a fourth runtime for the shared cases. */
async function browserParity(rec: Recorder, page: Page, seed: number, count: number): Promise<void> {
  const built = await Bun.build({ entrypoints: [join(import.meta.dir, "../runtime/browser-entry.mjs")], target: "browser", format: "iife" });
  if (!built.success) throw new Error(built.logs.join("\n"));
  await page.run(`${await built.outputs[0]!.text()}; 0`);
  const keys = await newKeys(6);
  const cases: Array<SeededCase> = [...(await scalarCases(keys[0]!)), ...jwkCases(keys[0]!), ...(await flagCases(keys[0]!)), ...(await clientDataCases(keys[0]!)), ...(await rootCases(keys)), ...(await confusionCases(keys[0]!)), ...(await httpCases(keys))];
  for (let i = 0; i < count; i += 1) cases.push(await randomCase(seed + i, keys), ...(await chainCase(seed + i, keys)));
  const plain = JSON.parse(JSON.stringify(cases)) as Array<SeededCase>;
  const local = await evaluateAll(mandate, payments, plain);
  for (let at = 0; at < plain.length; at += 200) {
    const seen = await page.run<Array<string>>(`__verdicts(JSON.parse(${JSON.stringify(JSON.stringify(plain.slice(at, at + 200)))}))`);
    seen.forEach((verdict, i) => rec.check(verdict === local[at + i], "chromium-parity", plain[at + i]!.seed ?? null, () => `${plain[at + i]!.id}: chromium ${verdict}, bun ${local[at + i]}`));
  }
  rec.hit("chromium verdicts", plain.length);
}

export async function runRedteam({ range, url }: CampaignOptions): Promise<CampaignResult> {
  const rec = new Recorder("e2e:redteam");
  const server = url === null ? createPlaygroundServer(0) : null;
  const target = url ?? `http://localhost:${server!.port}/`;
  try {
    const browser = await openBrowser();
    try {
      const proof = await ceremonyAttacks(rec, browser, target);
      await proofAttacks(rec, browser.page, target, proof);
      await browserParity(rec, browser.page, range.start, Math.min(500, 50 * range.count));
    } finally {
      browser.close();
    }
  } finally {
    server?.stop(true);
  }
  await chaos(rec, range.start, Math.min(30, 5 + range.count));
  return rec.result();
}
