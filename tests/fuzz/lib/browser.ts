/** Headless Chromium over the DevTools protocol, with a virtual CTAP2 authenticator. */

import { spawn } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

function findChromium(): string {
  const candidates: Array<string> = [];
  if (process.env.CHROME_BIN) candidates.push(process.env.CHROME_BIN);
  for (const cache of [process.env.PLAYWRIGHT_BROWSERS_PATH, join(homedir(), "Library/Caches/ms-playwright"), join(homedir(), ".cache/ms-playwright")]) {
    if (!cache || !existsSync(cache)) continue;
    for (const dir of readdirSync(cache).filter((n) => n.startsWith("chromium_headless_shell-")).sort().reverse()) {
      for (const platform of ["mac-arm64", "mac-x64", "linux64"]) candidates.push(join(cache, dir, `chrome-headless-shell-${platform}`, "chrome-headless-shell"));
    }
  }
  candidates.push("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium", "/usr/bin/chromium-browser");
  const found = candidates.find((path) => existsSync(path)) ?? ["google-chrome", "chromium", "chromium-browser"].map((c) => Bun.which(c)).find((p) => p !== null);
  if (!found) throw new Error("no Chromium found: set CHROME_BIN");
  return found;
}

export class Page {
  private nextId = 1;
  private readonly pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  readonly dialogs: Array<string> = [];

  constructor(private readonly socket: WebSocket) {
    socket.onmessage = (event) => {
      const msg = JSON.parse(String(event.data)) as { id?: number; method?: string; params?: { message?: string }; result?: unknown; error?: { message?: string } };
      if (msg.method === "Page.javascriptDialogOpening") {
        this.dialogs.push(msg.params?.message ?? "");
        void this.send("Page.handleJavaScriptDialog", { accept: false });
      }
      const entry = msg.id === undefined ? undefined : this.pending.get(msg.id);
      if (entry === undefined) return;
      this.pending.delete(msg.id!);
      if (msg.error) entry.reject(new Error(msg.error.message ?? "protocol error"));
      else entry.resolve(msg.result);
    };
  }

  send<T = Record<string, unknown>>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const id = this.nextId++;
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
      this.socket.send(JSON.stringify({ id, method, params }));
    });
  }

  async run<T = unknown>(expression: string): Promise<T> {
    const res = await this.send<{ result?: { value?: T }; exceptionDetails?: { text?: string; exception?: { description?: string } } }>("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (res.exceptionDetails) throw new Error(`page threw: ${res.exceptionDetails.exception?.description ?? res.exceptionDetails.text}`);
    return res.result?.value as T;
  }

  /** Wait until the expression is truthy. Returns whether it was before the deadline. */
  async until(expression: string, ms = 10_000): Promise<boolean> {
    for (const deadline = Date.now() + ms; Date.now() < deadline; await Bun.sleep(40)) if (await this.run<boolean>(`Boolean(${expression})`)) return true;
    return false;
  }

  text(testId: string): Promise<string> {
    return this.run(`document.querySelector('[data-testid="${testId}"]')?.textContent?.trim() ?? ""`);
  }

  async click(testId: string): Promise<void> {
    if (!(await this.run<boolean>(`(() => { const el = document.querySelector('[data-testid="${testId}"]'); if (!el || el.disabled) return false; el.click(); return true; })()`))) throw new Error(`cannot click ${testId}`);
  }

  fill(testId: string, value: string): Promise<void> {
    return this.run(`(() => { const el = document.querySelector('[data-testid="${testId}"]'); el.value = ${JSON.stringify(value)}; el.dispatchEvent(new Event("input", { bubbles: true })); })()`);
  }
}

export interface Browser {
  readonly page: Page;
  readonly authenticatorId: string;
  readonly close: () => void;
}

export async function openBrowser(): Promise<Browser> {
  const chrome = spawn(findChromium(), ["--headless=new", "--remote-debugging-port=0", "--no-first-run", "--no-default-browser-check", "--disable-gpu", "--disable-extensions", "--no-sandbox", "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
  try {
    let log = "";
    const endpoint = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`Chromium did not start: ${log.slice(-500)}`)), 45_000);
      chrome.stderr.on("data", (chunk: Buffer) => {
        log += chunk.toString();
        const match = /DevTools listening on (ws:\/\/\S+)/.exec(log);
        if (match === null) return;
        clearTimeout(timer);
        resolve(match[1]!);
      });
      chrome.on("exit", (code) => reject(new Error(`Chromium exited ${code}: ${log.slice(-500)}`)));
    });
    const origin = endpoint.replace(/^ws:/, "http:").replace(/\/devtools\/.*$/, "");
    const targets = (await (await fetch(`${origin}/json/list`)).json()) as ReadonlyArray<{ type: string; webSocketDebuggerUrl: string }>;
    const socket = new WebSocket(targets.find((t) => t.type === "page")!.webSocketDebuggerUrl);
    await new Promise<void>((resolve, reject) => {
      socket.onopen = () => resolve();
      socket.onerror = () => reject(new Error("DevTools connection failed"));
    });
    const page = new Page(socket);
    for (const domain of ["Page", "Runtime", "WebAuthn"]) await page.send(`${domain}.enable`);
    const { authenticatorId } = await page.send<{ authenticatorId: string }>("WebAuthn.addVirtualAuthenticator", {
      options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
    });
    return { page, authenticatorId, close: () => { socket.close(); chrome.kill("SIGKILL"); } };
  } catch (error) {
    chrome.kill("SIGKILL");
    throw error;
  }
}
