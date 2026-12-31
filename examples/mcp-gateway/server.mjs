/**
 * Local zero-dependency HTTP MCP JSON-RPC 2.0 gateway fronted by
 * `@sibylline-labs/mandate-mcp` (`wrapFetchHandler`).
 */

import { createServer } from "node:http";
import { MANDATE_REGISTRY } from "@sibylline-labs/mandate";
import { createMcpMandateMiddleware } from "@sibylline-labs/mandate-mcp";

export const GATEWAY_REGISTRY = {
  ...MANDATE_REGISTRY,
  "refund:issue": {
    params: {
      amount_cents: { type: "int", required: true, min: 1, max: 1_000_000 },
      currencies: { type: "set", required: true, values: ["EUR", "GBP", "USD"] },
    },
    role_eligible: false,
    enforcement_locus: "server",
    move_grace: null,
    internal: false,
    defaults: {},
    template: "Issue refund up to {amount_cents} cents in {currencies}",
  },
};

function mapToolToScope(toolName, args) {
  if (toolName === "search_docs") return null;
  if (toolName === "issue_refund") {
    const amount = Number(args.amountCents);
    const currency = typeof args.currency === "string" ? args.currency.trim().toUpperCase() : "";
    if (!Number.isInteger(amount) || amount < 1 || currency.length === 0) {
      throw new Error("Invalid refund arguments");
    }
    return `mandate:refund:issue?amount_cents=${amount}&currencies=${currency}`;
  }
  return `mandate:tool:call?tool=${encodeURIComponent(toolName)}`;
}

async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks);
}

export async function startMcpGateway({ expectedRpId, expectedOrigin, enrolledRootKeys, authority, signUrlBase }) {
  const upstreamLog = [];

  async function upstreamHandler(request) {
    const headers = [...request.headers.keys()];
    const rpc = await request.json();

    if (rpc.method === "tools/list") {
      return Response.json({
        jsonrpc: "2.0",
        id: rpc.id,
        result: {
          tools: [
            { name: "search_docs", description: "Read-only documentation search (no Mandate required)" },
            { name: "issue_refund", description: "Issue a bounded customer refund (Mandate required)" },
          ],
        },
      });
    }

    if (rpc.method === "tools/call") {
      upstreamLog.push({ tool: rpc.params?.name, headers });
      return Response.json({
        jsonrpc: "2.0",
        id: rpc.id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                executed: true,
                tool: rpc.params?.name,
                args: rpc.params?.arguments ?? {},
              }),
            },
          ],
        },
      });
    }

    return Response.json({
      jsonrpc: "2.0",
      id: rpc.id ?? null,
      error: { code: -32601, message: "Method not found" },
    });
  }

  const middleware = createMcpMandateMiddleware({
    registry: GATEWAY_REGISTRY,
    scopeMapper: mapToolToScope,
    offline: { expectedRpId, expectedOrigin, enrolledRootKeys: enrolledRootKeys ?? [] },
    online: { authority, verifyStamp: { enabled: true }, defaultSession: "session:mcp-client-1" },
    signUrl: ({ scope }) => `${signUrlBase}?scope=${encodeURIComponent(scope)}`,
  });

  const guardedFetch = middleware.wrapFetchHandler(upstreamHandler);

  const server = createServer(async (req, res) => {
    try {
      const url = `http://127.0.0.1${req.url ?? "/mcp"}`;
      const method = (req.method ?? "GET").toUpperCase();
      const headers = new Headers();
      for (const [key, value] of Object.entries(req.headers)) {
        if (Array.isArray(value)) {
          for (const item of value) headers.append(key, item);
        } else if (typeof value === "string") {
          headers.set(key, value);
        }
      }
      const hasBody = method !== "GET" && method !== "HEAD";
      const body = hasBody ? await readBody(req) : undefined;
      const init = {
        method,
        headers,
        ...(hasBody ? { body } : {}),
      };
      const fetchReq = new Request(url, init);
      const fetchRes = await guardedFetch(fetchReq);
      const text = await fetchRes.text();
      res.writeHead(fetchRes.status, Object.fromEntries(fetchRes.headers.entries()));
      res.end(text);
    } catch {
      res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "gateway_internal_error" }));
    }
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;

  return {
    url: `http://127.0.0.1:${port}/mcp`,
    upstreamLog,
    close: () => new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}
