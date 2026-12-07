/**
 * Local static server for the Mandate Passkey Playground.
 * WebAuthn requires a secure context (`https://` or `http://localhost`), never `file://`.
 */

import { existsSync, readFileSync } from "node:fs";
import { extname, join, resolve } from "node:path";

const ROOT = resolve(import.meta.dir);
const PORT = Number(process.env.PORT ?? 4173);

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
};

export function createPlaygroundServer(port = PORT) {
  return Bun.serve({
    hostname: "127.0.0.1",
    port,
    fetch(req) {
      const rawPath = new URL(req.url).pathname;
      const rel = rawPath === "/" ? "index.html" : rawPath.replace(/^\/+/, "");
      const target = resolve(ROOT, rel);
      if (!target.startsWith(ROOT) || !existsSync(target)) {
        return new Response("Not Found", { status: 404 });
      }
      const type = MIME[extname(target)] ?? "application/octet-stream";
      return new Response(readFileSync(target), {
        headers: { "content-type": type, "cache-control": "no-store" },
      });
    },
  });
}

if (import.meta.main) {
  const server = createPlaygroundServer();
  console.log(`Mandate Passkey Playground: http://localhost:${server.port}/`);
}
