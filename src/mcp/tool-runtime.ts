/**
 * MCP tool runtime — the framework half.
 *
 * Owns:
 *   - The `ToolDef` / `ToolAnnotations` contract every tool must satisfy
 *   - The dispatch loop that turns a tools/call JSON-RPC request into a
 *     handler invocation + a wrapped JSON-RPC response
 *   - `toPublicObject`: bigint → string coercion + `_`-prefixed field strip
 *   - Factory functions `createCallTool` / `createListTools` that bind a
 *     specific tool array
 *
 * Does NOT own:
 *   - Any specific tool definition (those live in `./tools.ts`, the
 *     project-replaceable layer)
 *   - JWT verification (oauth/auth.ts, run before this layer)
 *   - Rate limiting (rate-limit.ts, run before this layer)
 *   - Audit logging (mcp/server.ts, wraps each callTool invocation)
 *
 * OSS forks should not need to edit this file — the contract here is what
 * the MCP spec dictates (tools/call response shape, structuredContent,
 * isError, etc.). To customize behavior, edit `./tools.ts` instead.
 */

import { RelayerError } from '../errors.ts';
import type { AuthedCaller } from '../oauth/auth.ts';

export type ToolAnnotations = {
  title: string;
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
};

export type ToolDef = {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  /** Declared JSON Schema for structuredContent (MCP 2025-06-18 §tools.outputSchema). */
  outputSchema?: Record<string, unknown>;
  annotations: ToolAnnotations;
  handler: (args: any, caller: AuthedCaller) => Promise<unknown>;
};

/**
 * MCP tools/call response format (MCP 2025-11-25 §tools).
 * Errors throw; dispatch wraps with { isError: true, content: ... }.
 */
type TextPart = { type: 'text'; text: string };
type ImagePart = { type: 'image'; data: string; mimeType: string };
type ContentPart = TextPart | ImagePart;
export type ToolResult = {
  content: ContentPart[];
  structuredContent?: Record<string, unknown>;
  isError: boolean;
};

/** Bind a tool array to a callTool function. The framework knows nothing about which tools exist. */
export function createCallTool(tools: readonly ToolDef[]) {
  return async function callTool(
    name: string,
    args: unknown,
    caller: AuthedCaller,
  ): Promise<ToolResult> {
    const tool = tools.find((t) => t.name === name);
    if (!tool) {
      return {
        content: [{ type: 'text', text: JSON.stringify({ error: { code: 'unknown_tool', name } }) }],
        isError: true,
      };
    }

    try {
      const data = await tool.handler(args ?? {}, caller);
      const publicData = toPublicObject(data);
      const content: ContentPart[] = [{ type: 'text', text: JSON.stringify(publicData) }];
      return {
        content,
        structuredContent: publicData ?? undefined,
        isError: false,
      };
    } catch (e) {
      const err =
        e instanceof RelayerError
          ? e.toJSON()
          : { code: 'internal', message: e instanceof Error ? e.message : String(e) };
      return {
        content: [{ type: 'text', text: JSON.stringify({ error: err }) }],
        isError: true,
      };
    }
  };
}

/** Bind a tool array to a listTools function (returns the public surface only — no handlers). */
export function createListTools(tools: readonly ToolDef[]) {
  return function listTools() {
    return tools.map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema,
      outputSchema: t.outputSchema,
      annotations: t.annotations,
    }));
  };
}

/** Strip `_`-prefixed private fields, coerce bigint → string; null if not an object. */
function toPublicObject(data: unknown): Record<string, unknown> | null {
  if (typeof data !== 'object' || data === null || Array.isArray(data)) return null;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(data as Record<string, unknown>)) {
    if (k.startsWith('_')) continue;
    out[k] = typeof v === 'bigint' ? v.toString() : v;
  }
  return out;
}
