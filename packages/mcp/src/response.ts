/**
 * Structured MCP `mandate_required` response formatters (tool-error and JSON-RPC error envelopes).
 */

import type {
  JsonRpcId,
  JsonRpcResponse,
  McpMandateRequiredPayload,
  McpToolCallResult,
} from "./types.js";

export const DEFAULT_MANDATE_JSONRPC_ERROR_CODE = -32003;

/** Format a denial as a standard MCP `tools/call` result (`isError: true` + `structuredContent`). */
export function formatMcpMandateToolResult(payload: McpMandateRequiredPayload): McpToolCallResult {
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify(payload),
      },
    ],
    structuredContent: { ...payload },
  };
}

/** Format a denial as a JSON-RPC 2.0 error response (`error.data` carries the `mandate_required` payload). */
export function formatMcpJsonRpcError(
  id: JsonRpcId,
  payload: McpMandateRequiredPayload,
  code: number = DEFAULT_MANDATE_JSONRPC_ERROR_CODE,
): JsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code,
      message: payload.sign_url !== null
        ? `mandate_required (${payload.code}): obtain authority at ${payload.sign_url}`
        : `mandate_required (${payload.code}): ${payload.detail}`,
      data: payload,
    },
  };
}

/** Format a JSON-RPC 2.0 response for a denied `tools/call` according to `responseMode`. */
export function formatMcpDenialResponse(
  id: JsonRpcId,
  payload: McpMandateRequiredPayload,
  mode: "tool_error" | "jsonrpc_error" = "tool_error",
  errorCode: number = DEFAULT_MANDATE_JSONRPC_ERROR_CODE,
): JsonRpcResponse {
  if (mode === "jsonrpc_error") {
    return formatMcpJsonRpcError(id, payload, errorCode);
  }
  return {
    jsonrpc: "2.0",
    id,
    result: formatMcpMandateToolResult(payload),
  };
}
