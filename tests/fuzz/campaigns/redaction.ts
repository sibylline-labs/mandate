/**
 * `fuzz:redaction`: plant a secret where a caller would really put one, break something, and search every
 * result, thrown error, console line, and CLI stream for it.
 */

import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runCli } from "../../../packages/core/dist/cli/main.js";
import {
  attenuateOfflineProof,
  base64UrlEncode,
  createAuthorityClient,
  exportPrivateJwk,
  formatMandateHandle,
  generateMandateClaimToken,
  generateMandateHandleSecret,
  generateP256KeyPair,
  generateUlid,
  parseScope,
  utf8Encode,
  verifyAttestationBundle,
  verifyHttpRequest,
  verifyOfflineProof,
  verifyWebAuthnAssertion,
  type P256PrivateJwk,
} from "../../../packages/core/dist/index.js";
import { createMandateVerifier, extractCredentialFromInput } from "../../../packages/executor/dist/core.js";
import { createMcpMandateMiddleware } from "../../../packages/mcp/dist/index.js";
import {
  buildPaymentScope,
  createAgentCardPaymentAdapter,
  createCrossmintPaymentAdapter,
  createPaymentMandateGate,
  PAYMENT_MANDATE_REGISTRY,
  redactPaymentText,
  redactPaymentValue,
  verifyCardAuthorization,
} from "../../../packages/payments/dist/index.js";
import { authDataFor, clientDataFor, forgeAssertion, forgeJws, forgeLegacyRoot, forgeRoot, newKey, NOW, ORIGIN, rootRequest, RP_ID, type Key } from "../lib/forge.js";
import type { CampaignOptions } from "../lib/options.js";
import { createRng, type Rng } from "../lib/prng.js";
import { Recorder, type CampaignResult } from "../lib/report.js";

interface Secrets {
  readonly handle: string;
  readonly claim: string;
  readonly pan: string;
  readonly d: string;
  readonly api: string;
}

/** Sixteen digits that pass the Luhn check, as a real card number does. */
function cardNumber(rng: Rng): string {
  const body = `4${Array.from({ length: 14 }, () => rng.int(0, 9)).join("")}`;
  const sum = [...body].reduce((n, c, i) => n + (i % 2 === 0 ? (Number(c) * 2 > 9 ? Number(c) * 2 - 9 : Number(c) * 2) : Number(c)), 0);
  return `${body}${(10 - (sum % 10)) % 10}`;
}

/** Any 12 consecutive characters of a secret count as a leak, as do its base64url and URL-encoded forms. */
function leaked(text: string, secrets: Secrets): string | null {
  const needles: ReadonlyArray<readonly [string, string]> = [
    ["handle", secrets.handle.slice(-43)],
    ["claim token", secrets.claim.slice(-43)],
    ["card number", secrets.pan],
    ["private key", secrets.d],
    ["api key", secrets.api],
  ];
  const digits = text.replace(/(?<=\d)[ -](?=\d)/g, "");
  for (const [name, secret] of needles) {
    const forms = [encodeURIComponent(secret), base64UrlEncode(utf8Encode(secret)).slice(2, -4)];
    for (let i = 0; i + 12 <= secret.length; i += 4) forms.push(secret.slice(i, i + 12));
    if (forms.some((f) => text.includes(f) || (name === "card number" && digits.includes(f)))) return name;
  }
  return null;
}

/** Everything a caller could log from an outcome, including non-enumerable error fields. */
const dump = (v: unknown): string =>
  v instanceof Error ? JSON.stringify({ ...v, message: v.message, stack: v.stack, cause: String(v.cause) }) : (JSON.stringify(v) ?? String(v));

type Door = readonly [name: string, run: () => unknown];

const reply = (status: number, body: unknown): typeof fetch =>
  (async () => new Response(typeof body === "string" ? body : JSON.stringify(body), { status })) as unknown as typeof fetch;

/** An upstream that repeats what it was sent. Only a payment rail ever sees a card number. */
function broken(rng: Rng, secrets: Secrets, rail = false): typeof fetch {
  const message = `denied for ${secrets.handle}, ${secrets.claim}, key ${secrets.api}${rail ? `, card ${secrets.pan}` : ""}`;
  return rng.pick([
    reply(rng.pick([400, 401, 404, 409, 422, 500, 503]), { code: "upstream", message, detail: message, error_description: message }),
    reply(rng.pick([400, 500]), { error: { code: "upstream", message } }),
    // An authority's `code` is a field of its own, so it needs a secret of its own.
    reply(rng.pick([400, 500]), { code: rail ? "upstream" : rng.pick([secrets.handle, secrets.claim, secrets.api, message]), detail: "denied" }),
    reply(rng.pick([200, 502]), `<html>${message}</html>`),
    // A client returns an authority's 2xx body as it is, because a grant carries a new handle.
    reply(rail ? 200 : 403, { unexpected: message }),
    (async () => { throw new TypeError(message); }) as unknown as typeof fetch,
  ]);
}

const TOOL = "mandate:tool:call?tool=pay";

function coreDoors(rng: Rng, s: Secrets, holder: Key, proof: unknown, key: P256PrivateJwk, wrong: P256PrivateJwk): Array<Door> {
  const client = createAuthorityClient({ baseUrl: "https://authority.example", bearerToken: s.api, fetch: broken(rng, s) });
  const p = proof as Awaited<ReturnType<typeof forgeRoot>>;
  const leaves: Array<ReadonlyArray<string>> = [];
  const walk = (v: unknown, at: ReadonlyArray<string>): void => {
    if (typeof v === "object" && v !== null) for (const [k, x] of Object.entries(v)) walk(x, [...at, k]);
    else leaves.push(at);
  };
  walk(p, []);
  const planted = structuredClone(p) as unknown as Record<string, unknown>;
  const path = rng.pick(leaves);
  let cursor = planted;
  for (const step of path.slice(0, -1)) cursor = cursor[step] as Record<string, unknown>;
  cursor[path.at(-1)!] = s.handle;
  const options = { now: NOW, expectedRpId: RP_ID, expectedOrigin: ORIGIN, allowUnenrolledRoot: true };
  // A refused bundle also returns the checks that passed before it.
  const attest = async (pinned: { expectedRpId: string; expectedOrigin?: string }): Promise<unknown> => {
    const root = await forgeLegacyRoot(holder, { a: 1 }, { origin: `https://site.example/${rng.pick([s.handle, s.claim])}` });
    const child_attestation = { jws: await forgeJws(holder, { alg: "ES256" }, { parent_digest: "0" }), public_key_jwk: holder.jwk };
    return verifyAttestationBundle({ version: "mandate-offline-proof@1", root, child_attestation }, pinned);
  };
  const assertion = async (clientData: string, rpId?: string): Promise<unknown> =>
    verifyWebAuthnAssertion({ ...(await forgeAssertion(holder, { authData: await authDataFor(RP_ID, 5), clientData })), ...(rpId === undefined ? {} : { rpId }) }, holder.jwk, { expectedChallenge: "Yw" });
  return [
    ["client.use", () => client.use({ handle: s.handle, session: "s", scope: TOOL })],
    ["client.mintChild", () => client.mintChild({ parent: s.handle, session: "s", child: { exp: NOW, max_depth: 0, max_uses: 1, scopes: [TOOL], principal: { _tag: "session", session_id: "s" } } })],
    ["client.claimRequest", () => client.claimRequest("req1", s.claim)],
    ["client.claimRequest with the token as id", () => client.claimRequest(`${s.claim}/..`, s.claim)],
    ["client.revoke", () => client.revoke("m1", { handle: s.handle, session: "s" })],
    ["client.readLeaf", () => client.readLeaf(s.handle, "s")],
    ["client base url", () => createAuthorityClient({ baseUrl: `https://user:${s.api}@authority.example` })],
    [`proof field ${path.join(".")}`, () => verifyOfflineProof(planted, options)],
    ["origin holding the handle", () => attest({ expectedRpId: RP_ID })],
    ["pinned origin", () => attest(options)],
    ["client data type", () => assertion(clientDataFor("Yw", ORIGIN, s.handle))],
    ["assertion rpId", () => assertion(clientDataFor("Yw"), s.handle)],
    ["proof is the handle", () => verifyOfflineProof(s.handle, options)],
    ["required scope", () => verifyOfflineProof(p, { ...options, requiredScope: `mandate:tool:call?tool=${s.handle}` })],
    ["scope literal", () => parseScope(`mandate:tool:call?tool=${rng.pick([s.handle, s.claim, s.handle.toUpperCase()])}`)],
    ["http headers", () => verifyHttpRequest({ method: "GET", url: "https://api.example/", headers: { "X-Mandate-Proof": rng.pick([s.handle, JSON.stringify(p)]), "X-Mandate-Pop": s.handle } }, options)],
    ["attenuate with another key", () => attenuateOfflineProof(p, wrong, { scopes: [TOOL] }, options)],
    ["attenuate with a damaged key", () => attenuateOfflineProof(p, { ...key, x: `${key.x}!` }, { scopes: [TOOL] }, options)],
  ];
}

function middlewareDoors(rng: Rng, s: Secrets, proof: unknown): Array<Door> {
  const authority = { use: async () => rng.pick([() => ({ _tag: "refused" as const, code: "revoked" as const }), () => { throw new Error(`no ${s.handle}`); }])() };
  const mapper = rng.pick([() => TOOL, () => `mandate:tool:call?tool=${s.handle}`, () => { throw new Error(s.handle); }]);
  const seen: Array<unknown> = [];
  const mcp = createMcpMandateMiddleware({
    scopeMapper: mapper,
    now: () => NOW,
    offline: { allowUnenrolledRoot: true },
    online: rng.chance(0.5) ? { authority } : { client: { baseUrl: "https://authority.example", bearerToken: s.api, fetch: broken(rng, s) } },
    signUrl: `https://sign.example/?h=${s.handle}`,
    responseMode: rng.pick(["tool_error", "jsonrpc_error"]),
    onDecision: (d) => { seen.push(d); },
  });
  const credential = rng.pick<unknown>([s.handle, { handle: s.handle }, { handle: `${s.handle}x` }, { token: s.handle }, ` ${s.handle} `, { proof, handle: s.handle }, `{"handle":"${s.handle}"`, { handle: s.handle, session: s.claim }]);
  const call = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "pay", arguments: {}, _meta: { mandate: credential } } };
  const handler = mcp.wrapFetchHandler(async (req) => new Response(JSON.stringify({ headers: [...req.headers] })));
  const verifier = createMandateVerifier({ now: () => NOW, offline: { allowUnenrolledRoot: true }, online: { authority }, signUrl: () => `https://sign.example/${s.claim}` });
  return [
    ["mcp json-rpc", async () => [await mcp.handleJsonRpc(call, async () => null), seen]],
    ["mcp header", async () => (await handler(new Request("https://mcp.example/", { method: "POST", headers: { "x-mandate": s.handle }, body: JSON.stringify({ ...call, params: { name: "pay" } }) }))).text()],
    ["mcp header forwarded", async () => (await handler(new Request("https://mcp.example/", { method: "POST", headers: { "x-mandate": s.handle, "x-mandate-session": s.handle }, body: JSON.stringify({ ...call, method: "tools/list" }) }))).text()],
    ["executor verifier", () => verifier.verify({ toolName: "pay", requiredScope: TOOL, extracted: extractCredentialFromInput({ _mandate: credential }), session: "s" })],
  ];
}

function paymentDoors(rng: Rng, s: Secrets): Array<Door> {
  const gate = createPaymentMandateGate({
    online: { authority: { use: async ({ scope }) => ({ _tag: "granted", id: "m", use_id: "u", root_id: "r", scope, chain_digest: "c", attestation: "a.b.c", used_at: NOW }) } },
  });
  const credential = { kind: "online", handle: s.handle, session: "s" } as const;
  const fetchFn = broken(rng, s, true);
  const crossmint = createCrossmintPaymentAdapter({ gate, apiKey: s.api, getUserJwt: rng.pick([() => s.api, () => { throw new Error(s.api); }]), fetch: fetchFn });
  const agentcard = createAgentCardPaymentAdapter({ gate, ...rng.pick([{ accessToken: s.api }, { clientId: "id", clientSecret: s.api }]), fetch: fetchFn });
  const spaced = s.pan.replace(/(.{4})(?=.)/g, rng.pick(["$1 ", "$1-", "$1"]));
  const failing = createPaymentMandateGate({ online: { client: { baseUrl: "https://authority.example", bearerToken: s.api, fetch: broken(rng, s) } } });
  return [
    ["gate over a failing authority", () => failing.authorize({ rail: "agentcard", operation: "x", amountCents: 5, currency: "USD", credential, reserveSpend: true })],
    ["gate idempotency key", () => gate.authorize({ rail: "agentcard", operation: "x", amountCents: 5, currency: "USD", credential, reserveSpend: true, idempotencyKey: s.handle })],
    ["crossmint mint", async () => {
      const res = await crossmint.mintCredential({ credential, orderIntentId: "oi_1", amountCents: 5, currency: "USD", idempotencyKey: `k${rng.int(0, 9)}` });
      // `minted` is the credential the caller asked for. `redacted` is the copy meant for logs.
      return res.ok ? res.redacted : res;
    }],
    ["crossmint read", () => crossmint.getOrderIntent("oi_1")],
    ["agentcard issue", () => agentcard.issueCard({ credential, userId: "u", amountCents: 5, idempotencyKey: `k${rng.int(0, 9)}` })],
    ["agentcard read", () => agentcard.getCard("card_1")],
    ["card merchant name", () => verifyCardAuthorization({ request: { authorizationId: "a", amountCents: 5, currency: "USD", mcc: "5411", merchantName: `Shop ${spaced} ${s.handle}` }, proof: s.handle, enrolledPasskeys: [] }, { expectedRpId: RP_ID, expectedOrigin: ORIGIN })],
    ["payment text", () => redactPaymentText(`card ${spaced}; ${s.handle}; ${s.claim}; ${s.api}`, [s.api])],
    ["payment value", () => {
      const out = redactPaymentValue({ card: { number: s.pan, cvc: "737", nested: [{ PAN: s.pan, cvv: 737 }] }, note: `paid with ${spaced}`, api_key: s.api, Authorization: `Bearer ${s.api}`, list: [s.handle] }, []);
      const { cvc, nested } = (out as { card: { cvc: { last4: unknown }; nested: ReadonlyArray<{ cvv: { last4: unknown } }> } }).card;
      // A security code is too short to search for, so check that it was masked without its digits.
      return cvc.last4 === null && nested[0]!.cvv.last4 === null ? out : s.pan;
    }],
  ];
}

function cliDoors(rng: Rng, s: Secrets, dir: string, proof: unknown, key: P256PrivateJwk): Array<Door> {
  const file = (name: string, body: unknown): string => {
    const path = join(dir, name);
    writeFileSync(path, typeof body === "string" ? body : JSON.stringify(body));
    return path;
  };
  const cli = (args: ReadonlyArray<string>) => async (): Promise<string> => {
    const lines: Array<string> = [];
    const io = { stdout: (l: string) => void lines.push(l), stderr: (l: string) => void lines.push(l), env: { H: s.handle, T: s.api } };
    lines.push(String(await runCli([...args, ...(rng.chance(0.5) ? ["--json"] : [])], io)));
    return lines.join("\n");
  };
  const online = ["--authority", "http://127.0.0.1:1", "--allow-insecure-http", "--handle-env", "H", "--token-env", "T", "--session", "s", "--scope", "mandate:exec:run?argv_sha256={argv_sha256}"];
  const p = file("proof.json", proof);
  const k = file("key.json", key);
  return [
    // `--json` must come before `--`, so this door does not append it.
    ["cli exec", async () => { const out: Array<string> = []; await runCli(["exec", ...online, "--json", "--", "true"], { stdout: (l) => void out.push(l), stderr: (l) => void out.push(l), env: { H: s.handle, T: s.api } }); return out; }],
    ["cli verify a file holding a handle", cli(["verify", file("h.json", { version: "mandate-proof@1", root: s.handle, links: [s.claim] })])],
    ["cli verify a damaged file", cli(["verify", file("bad.json", `{"handle":"${s.handle}"`)])],
    ["cli inspect", cli(["inspect", file("i.json", { handle: s.handle })])],
    ["cli attenuate", cli(["attenuate", "--proof", p, "--key", k, "--scope", rng.pick(["mandate:tool:call?tool=other", TOOL, "nonsense"]), "--now", String(NOW)])],
    ["cli attenuate with a damaged key", cli(["attenuate", "--proof", p, "--key", file("k2.json", { ...key, crv: "P-384" }), "--scope", TOOL, "--now", String(NOW)])],
  ];
}

/** An Authority's error code is untrusted text. Only a short snake_case token may stand in for one. */
async function errorCodes(rec: Recorder): Promise<void> {
  const bearerToken = "opaque_token";
  const claim = generateMandateClaimToken();
  const kept = ["not_found", "http2_error", "a".repeat(64)];
  const replaced = ["", "Not_found", "not-found", "not found", "_x", "x_", "a__b", "2fa", "not_found\n", "a".repeat(65), "mct_abc", "x_mnd_abc", claim.toLowerCase(), claim, bearerToken, `x_${bearerToken}`, 7, null, ["not_found"]];
  for (const code of [...kept, ...replaced]) {
    const client = createAuthorityClient({ baseUrl: "https://authority.example", bearerToken, fetch: reply(418, { code }) });
    const got = await client.listRequests().then(() => "returned", (e: { readonly code: unknown }) => e.code);
    rec.check(got === (kept.includes(code as string) ? code : "http_418"), "error-code", null, () => `code ${JSON.stringify(code)} became ${JSON.stringify(got)}`);
  }
}

export async function runRedaction({ range, shard, inject }: CampaignOptions): Promise<CampaignResult> {
  const rec = new Recorder("fuzz:redaction");
  const dir = join(process.cwd(), "data/scratch/fuzz", `redaction-${process.pid}-${shard}`);
  mkdirSync(dir, { recursive: true });
  const consoleLines: Array<string> = [];
  const methods = ["log", "info", "warn", "error", "debug"] as const;
  const original = methods.map((m) => console[m]);
  methods.forEach((m) => { console[m] = (...args: ReadonlyArray<unknown>) => void consoleLines.push(args.map(dump).join(" ")); });
  try {
    const holder = await newKey();
    const [leaf, stranger] = await Promise.all([generateP256KeyPair(), generateP256KeyPair()]);
    const [key, wrong] = await Promise.all([exportPrivateJwk(leaf.privateKey), exportPrivateJwk(stranger.privateKey)]);
    const { d: _d, ...jwk } = key;
    const proof = await forgeRoot(holder, rootRequest({ scopes: [TOOL], max_depth: 1, cnf: { jwk } }));
    const pay = buildPaymentScope({ maxCents: 100, currency: "USD" });
    rec.check(parseScope(pay) !== null && Object.hasOwn(PAYMENT_MANDATE_REGISTRY, "payments:spend"), "setup", null, () => pay);

    if (shard === 0) await errorCodes(rec);

    for (let i = 0; i < range.count; i += 1) {
      const seed = range.start + i;
      const rng = createRng(seed);
      const secrets: Secrets = {
        handle: formatMandateHandle(generateUlid(), generateMandateHandleSecret()),
        claim: generateMandateClaimToken(),
        pan: cardNumber(rng),
        d: rng.chance(0.5) ? key.d : wrong.d,
        api: `api-${generateMandateHandleSecret()}`,
      };
      const doors = [...coreDoors(rng, secrets, holder, proof, key, wrong), ...middlewareDoors(rng, secrets, proof), ...paymentDoors(rng, secrets), ...cliDoors(rng, secrets, dir, proof, key)];
      if (inject === "echo") doors.push(["planted echo", () => ({ detail: `bad handle ${secrets.handle}` })]);
      for (const [name, run] of doors) {
        let outcome: unknown;
        try {
          outcome = await run();
          rec.hit("returned");
        } catch (error) {
          outcome = error;
          rec.hit("threw");
        }
        const text = `${dump(outcome)}\n${consoleLines.join("\n")}`;
        consoleLines.length = 0;
        const what = leaked(text, secrets);
        // The secret itself stays out of this report.
        rec.check(what === null, "no-leak", seed, () => `${name} exposed the ${what}`);
      }
    }
    return rec.result();
  } finally {
    methods.forEach((m, i) => { console[m] = original[i]!; });
    rmSync(dir, { recursive: true, force: true });
  }
}
