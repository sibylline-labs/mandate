/**
 * MCP server and HTTP JSON-RPC gateway middleware (`@sibylline-labs/mandate-mcp`).
 *
 * Intercepts standard MCP `tools/call` requests, verifies Tier 1 offline proofs or
 * Tier 2 online Mandate handles, strips `X-Mandate*` headers before proxying upstream,
 * and returns structured `mandate_required` + `sign_url` responses on denial.
 */

import { MANDATE_HEADER, MANDATE_PROOF_HEADER, MANDATE_SESSION_HEADER } from "./extract.js";
import {
  DEFAULT_MANDATE_JSONRPC_ERROR_CODE,
  formatMcpDenialResponse,
  formatMcpMandateToolResult,
} from "./response.js";
import type {
  JsonRpcId,
  JsonRpcRequest,
  JsonRpcResponse,
  McpMandateGrant,
  McpMandateOptions,
  McpRequestContext,
  McpToolCallResult,
  McpVerifyResult,
} from "./types.js";
import { createInternalMcpVerifier } from "./verify.js";

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

function parseToolCallParams(
  raw: unknown,
): { readonly ok: true; readonly name: string; readonly args: Record<string, unknown> } | { readonly ok: false } {
  if (!isRecord(raw) || typeof raw.name !== "string" || raw.name.trim().length === 0) {
    return { ok: false };
  }
  if (raw.arguments !== undefined && !isRecord(raw.arguments)) {
    return { ok: false };
  }
  return { ok: true, name: raw.name, args: raw.arguments ?? {} };
}

function isJsonRpcRequest(v: unknown): v is JsonRpcRequest {
  return isRecord(v) && v.jsonrpc === "2.0" && typeof v.method === "string";
}

function normalizeRpcId(id: unknown): JsonRpcId {
  return typeof id === "string" || typeof id === "number" ? id : null;
}

function cloneRequestWithoutMandateHeaders(req: Request, bodyText: string | null, strip: boolean): Request {
  const headers = new Headers(req.headers);
  if (strip) {
    headers.delete(MANDATE_HEADER);
    headers.delete(MANDATE_PROOF_HEADER);
    headers.delete(MANDATE_SESSION_HEADER);
  }
  const init: RequestInit = {
    method: req.method,
    headers,
    ...(bodyText !== null ? { body: bodyText } : {}),
  };
  return new Request(req.url, init);
}

export interface McpMandateMiddleware {
  readonly verify: (params: unknown, context?: McpRequestContext) => Promise<McpVerifyResult>;
  readonly handleToolCall: (
    params: unknown,
    next: (toolName: string, args: Record<string, unknown>, grant: McpMandateGrant) => Promise<McpToolCallResult>,
    context?: McpRequestContext,
  ) => Promise<McpToolCallResult>;
  readonly handleJsonRpc: (
    message: unknown,
    next: (request: JsonRpcRequest, grant?: McpMandateGrant) => Promise<JsonRpcResponse | null>,
    context?: McpRequestContext,
  ) => Promise<JsonRpcResponse | ReadonlyArray<JsonRpcResponse> | null>;
  readonly wrapFetchHandler: (
    upstream: (request: Request) => Promise<Response>,
  ) => (request: Request) => Promise<Response>;
  readonly wrapToolHandler: <Args extends Record<string, unknown>, Extra extends { readonly _meta?: Record<string, unknown>; readonly signal?: AbortSignal; readonly sessionId?: string }>(
    toolName: string,
    handler: (args: Args, extra: Extra, grant: McpMandateGrant) => Promise<McpToolCallResult>,
  ) => (args: Args, extra?: Extra) => Promise<McpToolCallResult>;
}

/** One-shot verification helper for a single MCP `tools/call` params object. */
export async function verifyMcpToolCall(
  params: unknown,
  options: McpMandateOptions,
  context?: McpRequestContext,
): Promise<McpVerifyResult> {
  return createMcpMandateMiddleware(options).verify(params, context);
}

/** Create a lazy, reusable MCP Mandate middleware instance. */
export function createMcpMandateMiddleware(options: McpMandateOptions): McpMandateMiddleware {
  const verifier = createInternalMcpVerifier(options);
  const responseMode = options.responseMode ?? "tool_error";
  const errorCode = options.jsonRpcErrorCode ?? DEFAULT_MANDATE_JSONRPC_ERROR_CODE;
  const stripHeaders = options.stripMandateHeaders !== false;

  const verify = async (params: unknown, context?: McpRequestContext): Promise<McpVerifyResult> => {
    const parsed = parseToolCallParams(params);
    if (!parsed.ok) {
      const required = {
        error: "mandate_required" as const,
        code: "invalid_structure" as const,
        tool: isRecord(params) && typeof params.name === "string" ? params.name : "",
        scope: null,
        description: null,
        detail: "Malformed MCP tools/call params",
        sign_url: null,
        request_id: null,
        expires_at: null,
      };
      const result: McpVerifyResult = { ok: false, code: "invalid_structure", detail: required.detail, tamper: true, required };
      await options.onDecision?.(result);
      return result;
    }
    return verifier.verifyCall(parsed.name, parsed.args, params, context);
  };

  const handleToolCall: McpMandateMiddleware["handleToolCall"] = async (params, next, context) => {
    const check = await verify(params, context);
    if (!check.ok) {
      return formatMcpMandateToolResult(check.required);
    }
    const parsed = parseToolCallParams(params);
    if (!parsed.ok) {
      return formatMcpMandateToolResult({
        error: "mandate_required",
        code: "invalid_structure",
        tool: "",
        scope: null,
        description: null,
        detail: "Malformed MCP tools/call params",
        sign_url: null,
        request_id: null,
        expires_at: null,
      });
    }
    return next(parsed.name, parsed.args, check.grant);
  };

  const handleSingleRpc = async (
    msg: unknown,
    next: (request: JsonRpcRequest, grant?: McpMandateGrant) => Promise<JsonRpcResponse | null>,
    context?: McpRequestContext,
  ): Promise<JsonRpcResponse | null> => {
    if (!isJsonRpcRequest(msg)) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } };
    }
    if (msg.method !== "tools/call") {
      return next(msg);
    }
    const check = await verify(msg.params, context);
    if (!check.ok) {
      return formatMcpDenialResponse(normalizeRpcId(msg.id), check.required, responseMode, errorCode);
    }
    return next(msg, check.grant);
  };

  const handleJsonRpc: McpMandateMiddleware["handleJsonRpc"] = async (message, next, context) => {
    if (Array.isArray(message)) {
      if (message.length === 0) {
        return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Empty JSON-RPC batch" } };
      }
      const responses: Array<JsonRpcResponse> = [];
      for (const item of message) {
        const res = await handleSingleRpc(item, next, context);
        if (res !== null) responses.push(res);
      }
      return responses.length > 0 ? responses : null;
    }
    return handleSingleRpc(message, next, context);
  };

  const wrapFetchHandler: McpMandateMiddleware["wrapFetchHandler"] = (upstream) => async (request) => {
    if (request.method.toUpperCase() !== "POST") {
      return upstream(stripHeaders ? cloneRequestWithoutMandateHeaders(request, null, true) : request);
    }

    const bodyText = await request.text();
    let parsed: unknown;
    try {
      parsed = JSON.parse(bodyText);
    } catch {
      return upstream(cloneRequestWithoutMandateHeaders(request, bodyText, stripHeaders));
    }

    const sessionId = request.headers.get("mcp-session-id") ?? undefined;
    const ctx: McpRequestContext = { headers: request.headers, ...(sessionId ? { sessionId } : {}) };

    // Single JSON-RPC request
    if (isJsonRpcRequest(parsed)) {
      if (parsed.method !== "tools/call") {
        return upstream(cloneRequestWithoutMandateHeaders(request, bodyText, stripHeaders));
      }
      const check = await verify(parsed.params, ctx);
      if (!check.ok) {
        const denial = formatMcpDenialResponse(normalizeRpcId(parsed.id), check.required, responseMode, errorCode);
        return new Response(JSON.stringify(denial), {
          status: 200,
          headers: { "content-type": "application/json", "cache-control": "no-store" },
        });
      }
      return upstream(cloneRequestWithoutMandateHeaders(request, bodyText, stripHeaders));
    }

    // JSON-RPC batch request: verify every `tools/call` before forwarding allowed items
    if (Array.isArray(parsed) && parsed.some((item) => isJsonRpcRequest(item) && item.method === "tools/call")) {
      const deniedByIndex = new Map<number, JsonRpcResponse>();
      const forwarded: Array<unknown> = [];
      for (let i = 0; i < parsed.length; i++) {
        const item = parsed[i];
        if (isJsonRpcRequest(item) && item.method === "tools/call") {
          const check = await verify(item.params, ctx);
          if (!check.ok) {
            deniedByIndex.set(i, formatMcpDenialResponse(normalizeRpcId(item.id), check.required, responseMode, errorCode));
            continue;
          }
        }
        forwarded.push(item);
      }
      if (deniedByIndex.size === 0) {
        return upstream(cloneRequestWithoutMandateHeaders(request, bodyText, stripHeaders));
      }
      if (forwarded.length === 0) {
        const body = [...deniedByIndex.values()];
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json", "cache-control": "no-store" },
        });
      }
      const upRes = await upstream(cloneRequestWithoutMandateHeaders(request, JSON.stringify(forwarded), stripHeaders));
      if (!upRes.ok) return upRes;
      const upJson: unknown = await upRes.json();
      const upList = Array.isArray(upJson) ? upJson : [upJson];
      const merged: Array<unknown> = [];
      let upCursor = 0;
      for (let i = 0; i < parsed.length; i++) {
        const denied = deniedByIndex.get(i);
        if (denied !== undefined) merged.push(denied);
        else if (upCursor < upList.length) merged.push(upList[upCursor++]);
      }
      return new Response(JSON.stringify(merged), {
        status: upRes.status,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      });
    }

    return upstream(cloneRequestWithoutMandateHeaders(request, bodyText, stripHeaders));
  };

  const wrapToolHandler: McpMandateMiddleware["wrapToolHandler"] =
    (toolName, handler) => async (args, extra) => {
      const params = {
        name: toolName,
        arguments: args,
        ...(extra?._meta !== undefined ? { _meta: extra._meta } : {}),
      };
      const ctx: McpRequestContext = {
        ...(extra?.sessionId !== undefined ? { sessionId: extra.sessionId } : {}),
        ...(extra?.signal !== undefined ? { signal: extra.signal } : {}),
        ...(extra?._meta !== undefined ? { meta: extra._meta } : {}),
      };
      const check = await verify(params, ctx);
      if (!check.ok) {
        return formatMcpMandateToolResult(check.required);
      }
      return handler(args, (extra ?? {}) as Parameters<typeof handler>[1], check.grant);
    };

  return { verify, handleToolCall, handleJsonRpc, wrapFetchHandler, wrapToolHandler };
}
