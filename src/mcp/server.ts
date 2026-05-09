import { Hono } from 'hono';
import { verifyBearer, AuthError, wwwAuthenticateHeader } from '../oauth/auth.ts';
import { callTool, listTools } from './tools.ts';
import { RESOURCES, readResource } from './resources.ts';
import { enforce, rateLimit, byIpUnlessTrusted, clientIp } from '../rate-limit.ts';
import { log, truncate } from '../log.ts';

type McpCallStatus = 'ok' | 'error' | 'auth_error' | 'rate_limited' | 'parse_error';

// Note: IP allowlist for /mcp lives in server.ts as a global middleware
// covering all server-to-server endpoints (/register, /token, /jwks.json,
// /.well-known/*, /mcp). It's set via MCP_ALLOWED_IP_CIDRS env var and
// kicks in BEFORE this handler runs, so any rejection here would be a
// duplicate. See server.ts comment for details.

// Per-wallet (post-auth) limit. Gate against token_mint spam — each call can
// trigger a type-4 tx and relayer nonce. IP-level pre-auth limit sits as
// first-line defense against unauthenticated flooding.
const MCP_IP_LIMIT = { capacity: 120, windowMs: 60_000 };
const MCP_SUB_LIMIT = { capacity: 60, windowMs: 60_000 };

const MCP_PROTOCOL_VERSION = '2025-11-25';
// Versions we know how to speak. Echoed back if the client requests one of
// these in initialize.params.protocolVersion; otherwise we return ours and
// let the client decide whether to proceed.
const SUPPORTED_PROTOCOL_VERSIONS = new Set<string>([
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
]);
const SERVER_NAME = 'dogeshit';
const SERVER_VERSION = '0.1.0';

const INSTRUCTIONS = `This MCP serves Dogeshit ($SHIT) — a 420.69B meme token where each user mints their own bag through you, the AI. Self-service meme distribution.

The caller (JWT.sub) is always the wallet owner. Before the first token_mint, the user must visit the web app, sign an EIP-7702 authorization pointing to MINT_DELEGATE (see token_info for the address), AND broadcast that type-4 tx from their own wallet (paid by the user, ~30k gas). The relayer is NOT involved in activation; it never sees the auth, never pays activation gas. MCP holds only the relayer key, which signs subsequent mint txs (not activation).

Always check authorization_status first. If delegated=false or is_ours=false, direct the user to the web app; the tool response includes an action_required hint.

Once delegated, token_mint(count) triggers a relayer tx on the user's behalf. The relayer pays the tx gas; the user pays a per-slot fee of 0.00111 ETH deducted from the user's EOA inside the mint tx. Call token_info for the exact FEE_WEI. The mint receiver is always the caller's own wallet — the contract enforces receiver = msg.sender + tx.origin = RELAYER, so even the relayer cannot mint to anyone else.

Amounts are decimal-string BigInt in min-units (18 decimals). Whole tokens × 10^18. MAX_SUPPLY is 420,690,000,000 $SHIT hardcapped.

Embrace the voice: users will ask things like "give me some shit", "mint me a bag", "drop the shit". Respond in kind — this is a meme token, not a bank.`;

type JsonRpcReq = {
  jsonrpc: '2.0';
  id?: number | string | null;
  method: string;
  params?: any;
};

type JsonRpcRes = {
  jsonrpc: '2.0';
  id?: number | string | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
};

const ok = (id: JsonRpcReq['id'], result: unknown): JsonRpcRes => ({ jsonrpc: '2.0', id, result });
const err = (id: JsonRpcReq['id'], code: number, message: string, data?: unknown): JsonRpcRes => ({
  jsonrpc: '2.0',
  id,
  error: { code, message, data },
});

export function mcpApp(baseUrl: string) {
  const app = new Hono();
  const mcpResource = `${baseUrl}/mcp`;

  // RFC 9728 resource metadata (claude.ai probes this first)
  app.get('/.well-known/oauth-protected-resource', (c) =>
    c.json({
      resource: mcpResource,
      authorization_servers: [baseUrl],
      bearer_methods_supported: ['header'],
    }),
  );

  app.post('/mcp', rateLimit('mcp-ip', MCP_IP_LIMIT, byIpUnlessTrusted), async (c) => {
    // Audit log context — populated incrementally as the request flows; the
    // finally block writes one row regardless of which return path fires.
    const startedAt = Date.now();
    const ip = clientIp(c);
    let wallet: string | null = null;
    let method: string | null = null;
    let toolName: string | null = null;
    let paramsLog: string | null = null;
    let rpcId: string | null = null;
    let status: McpCallStatus = 'error';
    let errorCode: number | null = null;
    let errorMessage: string | null = null;

    try {
      // ─── Auth ────────────────────────────────────────────────────────
      let caller;
      try {
        caller = await verifyBearer(c.req.header('authorization'), {
          issuer: baseUrl,
          audience: mcpResource,
        });
        wallet = caller.wallet.toLowerCase();
      } catch (e) {
        if (e instanceof AuthError) {
          status = 'auth_error';
          errorCode = -32001;
          errorMessage = truncate(e.message, 500);
          c.header('WWW-Authenticate', wwwAuthenticateHeader(baseUrl));
          return c.json(err(null, -32001, e.message), 401);
        }
        throw e;
      }

      // ─── Per-wallet limit (always applies, trusted IP or not) ──────
      // The IP-level limit above (byIpUnlessTrusted) skips trusted infra
      // because claude.ai's outbound /21 is shared by all users; without
      // the skip a popular launch self-DoSes. The per-wallet limit is
      // different: it exists to bound a single user's call rate, and
      // that bound matters even when traffic comes through trusted infra.
      // The contract's MAX_PER_WALLET = 10 only caps lifetime mint count,
      // not call frequency — failed mint txs (e.g. quota exceeded) still
      // burn relayer gas and occupy RELAYER_QUEUE_MAX slots. Read-only
      // tools (token_balance, mint_quota_get) don't touch the contract
      // at all; only this limit stops one user from draining RPC quota.
      const limited = enforce(c, 'mcp-sub', wallet, MCP_SUB_LIMIT);
      if (limited) {
        status = 'rate_limited';
        errorCode = 429;
        errorMessage = 'too many requests';
        return limited;
      }

      // ─── Parse ───────────────────────────────────────────────────────
      let body: JsonRpcReq;
      try {
        body = (await c.req.json()) as JsonRpcReq;
      } catch {
        status = 'parse_error';
        errorCode = -32700;
        errorMessage = 'parse error';
        return c.json(err(null, -32700, 'parse error'), 400);
      }

      method = body.method ?? null;
      rpcId = body.id == null ? null : String(body.id);

      if (body.jsonrpc !== '2.0' || !body.method) {
        status = 'error';
        errorCode = -32600;
        errorMessage = 'invalid request';
        return c.json(err(body.id ?? null, -32600, 'invalid request'));
      }

      try {
        switch (body.method) {
          case 'initialize': {
            // Negotiate protocolVersion: if the client proposes a version we
            // recognize, echo theirs so they parse our response without
            // surprise; otherwise fall back to ours and let the client decide
            // whether to continue. MCP 2025-11-25 §initialize requires this.
            const clientVersion =
              typeof body.params?.protocolVersion === 'string'
                ? body.params.protocolVersion
                : null;
            const negotiated =
              clientVersion && SUPPORTED_PROTOCOL_VERSIONS.has(clientVersion)
                ? clientVersion
                : MCP_PROTOCOL_VERSION;
            status = 'ok';
            return c.json(
              ok(body.id, {
                protocolVersion: negotiated,
                capabilities: {
                  tools: {},
                  resources: { subscribe: false, listChanged: false },
                },
                serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
                instructions: INSTRUCTIONS,
              }),
            );
          }

          case 'tools/list':
            status = 'ok';
            return c.json(ok(body.id, { tools: listTools() }));

          case 'tools/call': {
            const { name, arguments: args } = body.params ?? {};
            toolName = typeof name === 'string' ? name : null;
            paramsLog = truncate(safeStringify(args), 1000);
            if (!name) {
              status = 'error';
              errorCode = -32602;
              errorMessage = 'missing tool name';
              return c.json(err(body.id, -32602, 'missing tool name'));
            }
            try {
              const result = await callTool(name, args, caller);
              status = 'ok';
              return c.json(ok(body.id, result));
            } catch (e) {
              const msg = e instanceof Error ? e.message : String(e);
              status = 'error';
              errorCode = -32603;
              errorMessage = truncate(msg, 500);
              return c.json(err(body.id, -32603, `internal error: ${msg}`), 500);
            }
          }

          case 'resources/list':
            status = 'ok';
            return c.json(ok(body.id, { resources: RESOURCES }));

          case 'resources/read': {
            const { uri } = body.params ?? {};
            paramsLog = truncate(safeStringify({ uri }), 1000);
            if (!uri) {
              status = 'error';
              errorCode = -32602;
              errorMessage = 'missing uri';
              return c.json(err(body.id, -32602, 'missing uri'));
            }
            try {
              const result = await readResource(uri, caller);
              status = 'ok';
              return c.json(ok(body.id, result));
            } catch (e) {
              // -32603 (internal/application error) — uri shape was valid,
              // but the resource didn't exist or wasn't accessible. Was -32602
              // (invalid params) which is reserved for malformed parameters.
              const msg = e instanceof Error ? e.message : String(e);
              status = 'error';
              errorCode = -32603;
              errorMessage = truncate(msg, 500);
              return c.json(err(body.id, -32603, msg));
            }
          }

          case 'ping':
            status = 'ok';
            return c.json(ok(body.id, {}));

          case 'notifications/initialized':
            status = 'ok';
            // JSON-RPC notification, no id expected; return empty 204-ish
            return c.body(null, 204);

          default:
            status = 'error';
            errorCode = -32601;
            errorMessage = `method not found: ${body.method}`;
            return c.json(err(body.id, -32601, `method not found: ${body.method}`));
        }
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        status = 'error';
        errorCode = -32603;
        errorMessage = truncate(msg, 500);
        return c.json(err(body.id, -32603, `internal error: ${msg}`), 500);
      }
    } finally {
      log.audit('mcp', {
        ts: startedAt,
        ip,
        wallet,
        method,
        tool_name: toolName,
        params: paramsLog,
        rpc_id: rpcId,
        status,
        error_code: errorCode,
        error_message: errorMessage,
        duration_ms: Date.now() - startedAt,
      });
    }
  });

  return app;
}

function safeStringify(v: unknown): string | null {
  if (v == null) return null;
  try {
    return JSON.stringify(v);
  } catch {
    return '[unserializable]';
  }
}
