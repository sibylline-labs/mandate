import { describe, expect, test } from "bun:test";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, readdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  attenuateOfflineProof,
  base64UrlDecode,
  base64UrlEncode,
  generateUlid,
  utf8Encode,
  verifyOfflineProof,
  type MandateOfflineProof,
} from "@sibylline-labs/mandate";
import { createSoftAuthenticator, type SignAssertionOverrides } from "@sibylline-labs/mandate/testing";
import legacyVectors from "../../vectors/legacy-attestation-v1.json" with { type: "json" };
import { createPlaygroundServer } from "../../playground/serve.js";

function findChromiumBinary(): string | null {
  const fromEnv = process.env.CHROME_BIN;
  if (fromEnv && existsSync(fromEnv)) return fromEnv;

  const cacheDirs = [
    process.env.PLAYWRIGHT_BROWSERS_PATH,
    join(homedir(), "Library/Caches/ms-playwright"),
    join(homedir(), ".cache/ms-playwright"),
  ].filter((d): d is string => typeof d === "string" && d.length > 0 && existsSync(d));
  for (const cacheDir of cacheDirs) {
    const dirs = readdirSync(cacheDir)
      .filter((name) => name.startsWith("chromium_headless_shell-"))
      .sort()
      .reverse();
    for (const dir of dirs) {
      for (const sub of [
        "chrome-headless-shell-mac-arm64/chrome-headless-shell",
        "chrome-headless-shell-mac-x64/chrome-headless-shell",
        "chrome-headless-shell-linux64/chrome-headless-shell",
      ]) {
        const candidate = join(cacheDir, dir, sub);
        if (existsSync(candidate)) return candidate;
      }
    }
  }

  const staticPaths = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ];
  for (const path of staticPaths) {
    if (existsSync(path)) return path;
  }

  for (const cmd of ["google-chrome", "chromium", "chromium-browser"]) {
    const probe = spawnSync("which", [cmd], { encoding: "utf8" });
    const resolved = probe.stdout?.trim();
    if (probe.status === 0 && resolved && existsSync(resolved)) return resolved;
  }
  return null;
}

class CdpClient {
  private nextId = 1;
  private readonly pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();

  constructor(private readonly ws: WebSocket) {
    ws.onmessage = (ev) => {
      const msg = JSON.parse(String(ev.data)) as { id?: number; result?: unknown; error?: { message?: string } };
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const entry = this.pending.get(msg.id)!;
        this.pending.delete(msg.id);
        if (msg.error) entry.reject(new Error(msg.error.message ?? JSON.stringify(msg.error)));
        else entry.resolve(msg.result);
      }
    };
  }

  send<T = Record<string, unknown>>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const id = this.nextId++;
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalValue<T = unknown>(expression: string): Promise<T> {
    const res = await this.send<{ result?: { value?: T }; exceptionDetails?: { text?: string } }>(
      "Runtime.evaluate",
      { expression, awaitPromise: true, returnByValue: true },
    );
    if (res.exceptionDetails) {
      throw new Error(`Browser eval failed: ${res.exceptionDetails.text ?? JSON.stringify(res.exceptionDetails)}`);
    }
    return res.result?.value as T;
  }

  async waitFor(predicateJs: string, timeoutMs = 10_000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (await this.evalValue<boolean>(`Boolean(${predicateJs})`)) return;
      await new Promise((r) => setTimeout(r, 50));
    }
    throw new Error(`Timed out waiting for: ${predicateJs}`);
  }

  async click(testId: string): Promise<void> {
    const ok = await this.evalValue<boolean>(
      `(() => { const el = document.querySelector('[data-testid="${testId}"]'); if (!el || el.disabled) return false; el.click(); return true; })()`,
    );
    if (!ok) throw new Error(`Could not click [data-testid="${testId}"] (missing or disabled)`);
  }

  async textOf(testId: string): Promise<string> {
    return (
      (await this.evalValue<string>(
        `document.querySelector('[data-testid="${testId}"]')?.textContent?.trim() ?? ""`,
      )) ?? ""
    );
  }
}

interface PlaygroundPage {
  readonly cdp: CdpClient;
  readonly origin: string;
  readonly close: () => void;
}

/** Build the playground, serve it, and open it in headless Chromium with a virtual CTAP2 authenticator. */
async function launchPlayground(): Promise<PlaygroundPage> {
  const chromeBin = findChromiumBinary();
  if (!chromeBin) {
    throw new Error("No Chromium/Chrome binary found for virtual WebAuthn browser E2E (set CHROME_BIN).");
  }

  const build = spawnSync("bun", ["scripts/build-playground.ts"], { encoding: "utf8" });
  expect(build.status).toBe(0);

  const server = createPlaygroundServer(0);
  const origin = `http://localhost:${server.port}`;
  const chrome = spawn(
    chromeBin,
    [
      "--headless=new",
      "--remote-debugging-port=0",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-gpu",
      "--disable-extensions",
      "--no-sandbox",
      "--window-size=1440,1180",
      "about:blank",
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );

  let ws: WebSocket | null = null;
  const close = (): void => {
    ws?.close();
    chrome.kill("SIGKILL");
    server.stop(true);
  };
  try {
    let stderr = "";
    const wsUrl = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`Chromium startup timed out: ${stderr}`)), 45_000);
      chrome.stderr.on("data", (chunk) => {
        stderr += chunk.toString();
        const match = stderr.match(/DevTools listening on (ws:\/\/\S+)/);
        if (match) {
          clearTimeout(timer);
          resolve(match[1]!);
        }
      });
      chrome.on("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`Chromium exited ${code}: ${stderr}`));
      });
    });

    const debugOrigin = wsUrl.replace(/^ws:\/\//, "http://").replace(/\/devtools\/.*$/, "");
    const targets = (await fetch(`${debugOrigin}/json/list`).then((r) => r.json())) as Array<{
      type: string;
      webSocketDebuggerUrl: string;
    }>;
    const pageTarget = targets.find((t) => t.type === "page") ?? targets[0]!;
    ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
    await new Promise<void>((res, rej) => {
      ws!.onopen = () => res();
      ws!.onerror = () => rej(new Error("CDP WebSocket connection failed"));
    });

    const cdp = new CdpClient(ws);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1440,
      height: 1180,
      deviceScaleFactor: 2,
      mobile: false,
    });
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });

    await cdp.send("Page.navigate", { url: `${origin}/` });
    await cdp.waitFor(`document.querySelector('[data-testid="root-digest"]')?.textContent?.length === 43`);
    return { cdp, origin, close };
  } catch (err) {
    close();
    throw err;
  }
}

const FOREIGN_ORIGIN = "https://localhost:8443";

type LinkEdit = { readonly header?: Record<string, unknown>; readonly payload?: Record<string, unknown> };

/** Re-sign a delegation link with the real delegating key after adding header or payload members. */
async function resignLink(link: string, key: CryptoKey, edit: LinkEdit): Promise<string> {
  const segments = link.split(".").slice(0, 2).map((segment, i) => {
    const members = JSON.parse(new TextDecoder().decode(base64UrlDecode(segment)!)) as Record<string, unknown>;
    return base64UrlEncode(utf8Encode(JSON.stringify({ ...members, ...(i === 0 ? edit.header : edit.payload) })));
  });
  const input = segments.join(".");
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, utf8Encode(input));
  return `${input}.${base64UrlEncode(new Uint8Array(sig))}`;
}

/** Proofs signed by real P-256 keys: two that must verify on `origin`, and one per forgery with its refusal code. */
async function mintProofs(origin: string) {
  const auth = await createSoftAuthenticator({ rpId: "localhost", origin });
  const holder = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const { x, y } = await crypto.subtle.exportKey("jwk", holder.publicKey);
  const now = Math.floor(Date.now() / 1000);
  const scopes = ["mandate:tool:call?tool=refund"];
  const signRoot = (overrides?: SignAssertionOverrides): Promise<MandateOfflineProof> =>
    auth.signRootProof(
      {
        request_id: generateUlid(),
        iat: now,
        exp: now + 3600,
        max_depth: 2,
        max_uses: 5,
        scopes,
        principal: { _tag: "member", member_id: `mem_${generateUlid()}` },
        cnf: { jwk: { kty: "EC", crv: "P-256", x: x!, y: y! } },
      },
      overrides,
    );

  const root = await signRoot();
  const attenuated = await attenuateOfflineProof(root, holder.privateKey, { scopes }, { expectedOrigin: origin });
  if (!attenuated.ok) throw new Error(`Could not mint the control chain: ${attenuated.code}`);
  const withLink = async (edit: LinkEdit): Promise<MandateOfflineProof> => ({
    ...attenuated.proof,
    links: [await resignLink(attenuated.linkJws, holder.privateKey, edit)],
  });
  const foreign = await signRoot({ origin: FOREIGN_ORIGIN });

  const valid: ReadonlyArray<readonly [string, unknown]> = [
    ["root", root],
    ["re-signed link with no edit", await withLink({})],
  ];
  const forged: ReadonlyArray<readonly [string, unknown, string]> = [
    [
      "undeclared root claim",
      { ...root, root: { ...root.root, request: { ...root.root.request, admin: true } } },
      "invalid_structure",
    ],
    ["undeclared link claim", await withLink({ payload: { admin: true } }), "invalid_structure"],
    ["foreign origin", foreign, "origin_mismatch"],
    ["raw P1363 signature", await signRoot({ rawP1363: true }), "invalid_signature"],
    ["crit header on a link", await withLink({ header: { crit: ["b64"], b64: true } }), "bad_jws"],
  ];
  return { valid, forged, foreign };
}

describe("Passkey Playground virtual WebAuthn browser E2E", () => {
  // admits: integration: drives the real zero-backend playground SPA in headless Chromium with a
  // CDP CTAP2 virtual WebAuthn authenticator through enrol -> sign -> widen-refuse -> narrows()
  // attenuate -> 1-byte tamper rejections -> export -> standalone offline verifier.
  test("exercises real WebAuthn sign -> attenuate -> tamper-reject -> export -> verify", async () => {
    const { cdp, origin, close } = await launchPlayground();
    try {
      // 0. Verify dynamic RP ID defaulted from window.location.hostname and Agent Browser & Fintech preset is first
      const rpIdVal = await cdp.evalValue<string>(`document.querySelector('[data-testid="rp-id"]')?.value ?? ""`);
      expect(rpIdVal).toBe("localhost");
      const presetVal = await cdp.evalValue<string>(`document.querySelector('[data-testid="preset-select"]')?.value ?? ""`);
      expect(presetVal).toBe("agent-browser-fintech");

      // 1. Enrol virtual Touch ID / CTAP2 passkey
      await cdp.click("btn-enrol");
      await cdp.waitFor(`document.querySelector('[data-testid="key-status"]')?.textContent?.includes("Enrolled ES256 passkey")`);
      expect(await cdp.textOf("key-status")).toContain("Enrolled ES256 passkey");
      expect(await cdp.textOf("key-mode-badge")).toContain("HARDWARE PASSKEY");

      // 2. Sign root mandate with passkey -> VERIFIED OFFLINE (UP=1, UV=1)
      await cdp.click("btn-sign");
      await cdp.waitFor(`document.querySelector('[data-testid="verify-status"]')?.textContent === "VERIFIED OFFLINE"`);
      expect(await cdp.textOf("verify-summary")).toContain("depth=0");

      // 3a. Live narrows() refuses widening attempt
      await cdp.click("btn-preset-widen");
      await cdp.waitFor(`document.querySelector('[data-testid="narrows-status"]')?.textContent?.includes("WIDENED")`);
      await cdp.click("btn-attenuate");
      await cdp.waitFor(`document.querySelector('[data-testid="attenuate-status"]')?.textContent?.includes("Refused (widened)")`);
      expect(await cdp.textOf("attenuate-status")).toContain("Refused (widened)");

      // 3b. Live narrows() accepts narrowed child scope -> depth=1 VERIFIED OFFLINE
      await cdp.click("btn-preset-narrow");
      await cdp.waitFor(`document.querySelector('[data-testid="narrows-status"]')?.textContent?.includes("NARROWED")`);
      await cdp.click("btn-attenuate");
      await cdp.waitFor(`document.querySelector('[data-testid="verify-summary"]')?.textContent?.includes("depth=1")`);
      expect(await cdp.textOf("verify-status")).toBe("VERIFIED OFFLINE");

      // 3c. Edge HTTP Request & PoP Verifier panel: Authorized GET + 4 attacks
      await cdp.click("btn-pop-ok");
      await cdp.waitFor(`document.querySelector('[data-testid="pop-status"]')?.textContent === "EDGE ALLOWED (200)"`);
      expect(await cdp.textOf("pop-status")).toBe("EDGE ALLOWED (200)");

      // Capture full-page screenshot of the live verified 2-hop chain + Edge HTTP PoP panel when requested
      const screenshotPath = process.env.PLAYGROUND_SCREENSHOT_PATH;
      if (screenshotPath) {
        const shot = await cdp.send<{ data: string }>("Page.captureScreenshot", {
          format: "png",
          captureBeyondViewport: true,
        });
        writeFileSync(screenshotPath, Buffer.from(shot.data, "base64"));
      }

      const popAttacks: Array<[string, string]> = [
        ["btn-pop-replay-path", "code: pop_request_mismatch"],
        ["btn-pop-no-key", "code: missing_pop"],
        ["btn-pop-tamper", "code: pop_invalid_signature"],
        ["btn-pop-replay-jti", "code: pop_replayed"],
      ];
      for (const [btnId, expectedCode] of popAttacks) {
        await cdp.click(btnId);
        await cdp.waitFor(`document.querySelector('[data-testid="pop-code"]')?.textContent === "${expectedCode}"`);
        expect(await cdp.textOf("pop-status")).toContain("EDGE REFUSED");
        expect(await cdp.textOf("pop-code")).toBe(expectedCode);
      }

      // 4. Tamper Lab: all 4 single-byte attacks rejected with exact WebCrypto codes
      const tampers: Array<[string, string]> = [
        ["btn-tamper-scope", "code: challenge_mismatch"],
        ["btn-tamper-sig", "code: invalid_signature"],
        ["btn-tamper-uv", "code: user_verification_required"],
        ["btn-tamper-link", "code: invalid_signature"],
      ];
      for (const [btnId, expectedCode] of tampers) {
        await cdp.click(btnId);
        await cdp.waitFor(`document.querySelector('[data-testid="verify-code"]')?.textContent === "${expectedCode}"`);
        expect(await cdp.textOf("verify-status")).toBe("REJECTED BY WEBCRYPTO");
        expect(await cdp.textOf("verify-code")).toBe(expectedCode);
      }

      // 5. Restore untampered proof -> VERIFIED OFFLINE again
      await cdp.click("btn-restore");
      await cdp.waitFor(`document.querySelector('[data-testid="verify-status"]')?.textContent === "VERIFIED OFFLINE"`);

      // 6. Export bundle and verify in BOTH standalone browser verifier AND Bun core verifier
      const exportedJson = await cdp.evalValue<string>(
        `document.querySelector('[data-testid="proof-json"]')?.value ?? ""`,
      );
      const parsed = JSON.parse(exportedJson) as unknown;
      const bunCheck = await verifyOfflineProof(parsed, {
        expectedRpId: "localhost",
        enrolledRootKeys: [(parsed as MandateOfflineProof).root.public_key_jwk],
        requiredScope: "mandate:http:request?methods=GET&target=url:api.bank.example/v1/accounts/acct_42",
      });
      expect(bunCheck.ok).toBe(true);
      if (bunCheck.ok) expect(bunCheck.depth).toBe(1);

      await cdp.click("btn-send-verifier");
      await cdp.waitFor(`document.querySelector('[data-testid="standalone-status"]')?.textContent === "VERIFIED OFFLINE"`);
      expect(await cdp.textOf("standalone-status")).toBe("VERIFIED OFFLINE");
      expect(await cdp.evalValue<string>(`document.querySelector('[data-testid="standalone-origin"]').value`)).toBe(origin);

      // 7. Switch back and verify clearly badged Simulated Software Key fallback works end-to-end
      await cdp.click("tab-ceremony");
      await cdp.click("btn-enrol-sim");
      await cdp.waitFor(`document.querySelector('[data-testid="key-mode-badge"]')?.textContent?.includes("SIMULATED SOFTWARE KEY")`);
      expect(await cdp.textOf("key-mode-badge")).toContain("SIMULATED SOFTWARE KEY");
      await cdp.click("btn-sign");
      await cdp.waitFor(`document.querySelector('[data-testid="sim-warning-banner"]')?.textContent?.includes("SIMULATED SOFTWARE KEY")`);
      expect(await cdp.textOf("verify-status")).toBe("VERIFIED OFFLINE");
      await cdp.click("btn-pop-ok");
      await cdp.waitFor(`document.querySelector('[data-testid="pop-status"]')?.textContent === "EDGE ALLOWED (200)"`);
      expect(await cdp.textOf("pop-status")).toBe("EDGE ALLOWED (200)");
    } finally {
      close();
    }
  }, 30_000);

  // admits: integration: only the bundled page in a browser shows that its forms and buttons hand the
  // SDK every pin; each forgery is signed by a real key, so nothing but the named defect can refuse it.
  test("the built page refuses undeclared claims, foreign origins, raw P1363 signatures and crit headers", async () => {
    const { cdp, origin, close } = await launchPlayground();
    try {
      const { valid, forged, foreign } = await mintProofs(origin);

      const verdict = async (prefix: "verify" | "standalone", button: string, fields: Record<string, string>): Promise<string> => {
        await cdp.evalValue(`(() => {
          document.getElementById("${prefix}-output").innerHTML = "";
          for (const [id, value] of Object.entries(${JSON.stringify(fields)})) document.getElementById(id).value = value;
        })()`);
        await cdp.click(button);
        await cdp.waitFor(`document.querySelector('[data-testid="${prefix}-status"]')`);
        return (await cdp.textOf(`${prefix}-code`)) || cdp.textOf(`${prefix}-status`);
      };
      const inCeremonyTab = (proof: unknown): Promise<string> =>
        verdict("verify", "btn-verify-raw", { "proof-json": JSON.stringify(proof), "probe-scope": "" });
      const inVerifierTab = (proof: unknown, expectedOrigin: string): Promise<string> =>
        verdict("standalone", "btn-standalone-verify", {
          "standalone-input": JSON.stringify(proof),
          "standalone-rpid": "localhost",
          "standalone-origin": expectedOrigin,
        });

      const seen: string[] = [];
      const wanted: string[] = [];
      for (const [name, proof, code] of [...valid, ...forged]) {
        const want = code === undefined ? "VERIFIED OFFLINE" : `code: ${code}`;
        seen.push(`${name} | ${await inCeremonyTab(proof)} | ${await inVerifierTab(proof, origin)}`);
        // The ceremony tab accepts only the passkey enrolled on the page, and refuses any other root before it reads the links.
        const rootVerifies = code === undefined || name.includes("link");
        wanted.push(`${name} | ${rootVerifies ? "code: root_key_not_enrolled" : want} | ${want}`);
      }
      expect(seen).toEqual(wanted);

      // The verifier tab pins an origin only when asked, so a proof from another site stays verifiable.
      expect(await inVerifierTab(foreign, "")).toBe("VERIFIED OFFLINE");
      expect(await inVerifierTab(foreign, FOREIGN_ORIGIN)).toBe("VERIFIED OFFLINE");
      const legacy = legacyVectors.cases.find((c) => c.id === "valid_legacy_root_and_child")!.bundle;
      expect(await inVerifierTab(legacy, "http://localhost:8787")).toStartWith("VERIFIED OFFLINE (legacy");
      expect(await inVerifierTab(legacy, origin)).toBe("REJECTED (origin_mismatch)");

      // Edge PoP and attenuation only take proofs signed in the page, so rewrite the bytes the page signs.
      const rewriteSignedText = (from: string, to: string): Promise<unknown> =>
        cdp.evalValue(`(() => {
          const encode = (window.__encode ??= TextEncoder.prototype.encode);
          TextEncoder.prototype.encode = function (text = "") {
            return encode.call(this, text.replace(${JSON.stringify(from)}, ${JSON.stringify(to)}));
          };
        })()`);
      const popVerdict = async (button: string): Promise<string> => {
        await cdp.evalValue(`document.getElementById("edge-pop-output").innerHTML = ""`);
        await cdp.click(button);
        await cdp.waitFor(`document.querySelector('[data-testid="pop-code"]')`);
        return cdp.textOf("pop-code");
      };
      await cdp.click("btn-enrol-sim");
      await cdp.waitFor(`!document.querySelector('[data-testid="btn-sign"]').disabled`);

      await cdp.click("btn-sign");
      await cdp.waitFor(`document.querySelector('[data-testid="sign-status"]').textContent.startsWith("Signed")`);
      await rewriteSignedText(`{"alg":"ES256","typ":"mandate-pop+jws"}`, `{"alg":"ES256","b64":true,"crit":["b64"],"typ":"mandate-pop+jws"}`);
      expect(await popVerdict("btn-pop-ok")).toBe("code: invalid_pop");

      await rewriteSignedText(`"origin":"${origin}","crossOrigin"`, `"origin":"${FOREIGN_ORIGIN}","crossOrigin"`);
      await cdp.evalValue(`document.querySelector('[data-testid="sign-status"]').textContent = ""`);
      await cdp.click("btn-sign");
      await cdp.waitFor(`document.querySelector('[data-testid="sign-status"]').textContent.startsWith("Signed")`);
      await cdp.waitFor(`document.querySelector('[data-testid="verify-code"]')?.textContent === "code: origin_mismatch"`);
      for (const button of ["btn-pop-ok", "btn-pop-replay-path", "btn-pop-tamper", "btn-pop-replay-jti"]) {
        expect(`${button} ${await popVerdict(button)}`).toBe(`${button} code: origin_mismatch`);
      }
      // The page disables attenuation for a refused proof; the handler must refuse on its own as well.
      await cdp.evalValue(`document.querySelector('[data-testid="btn-attenuate"]').disabled = false`);
      await cdp.click("btn-attenuate");
      await cdp.waitFor(`document.querySelector('[data-testid="attenuate-status"]').textContent.includes("(origin_mismatch)")`);
    } finally {
      close();
    }
  }, 60_000);
});
