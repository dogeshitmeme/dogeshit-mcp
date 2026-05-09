import { Hono } from 'hono';
import type { Address, SignedAuthorization } from 'viem';
import { isAddress } from 'viem';
import { config, relayerAccount, publicClient } from './config.ts';
import {
  revoke,
  getTokenConsts,
  getFeeWei,
  prewarmImmutables,
  queueStats,
} from './relayer.ts';
import { RelayerError } from './errors.ts';
import { mcpApp } from './mcp/server.ts';
import { oauthApp } from './oauth/server.ts';
import { closeDb as closeOauthDb, ping as pingOauthDb } from './oauth/store.ts';
import { rateLimit, byIp, clientIp } from './rate-limit.ts';
import { inCidr } from './cidr.ts';
import { log } from './log.ts';

const app = new Hono();
// Strip a single trailing slash so `${baseUrl}/path` doesn't produce `//path`.
// Real-world bite: `BASE_URL=https://sepolia.dogeshit.meme/` (with trailing
// /) produced SIWE messages with `URI: https://.../authorize`, which fails
// strict SIWE URI normalization on some wallets and looks broken to users.
function stripTrailingSlash(s: string): string {
  return s.endsWith('/') ? s.slice(0, -1) : s;
}
// `||` not `??` — also fall back to localhost when BASE_URL= (empty string) in .env
const baseUrl = stripTrailingSlash(
  process.env.BASE_URL || `http://127.0.0.1:${process.env.PORT ?? 42069}`,
);
// Frontend can live anywhere — different host, port, or even another origin.
// Backend doesn't assume a port; if FRONTEND_URL is unset, default to a common
// dev origin (Next.js / Vite typically use 4309 / 5173 / 3000). Override in .env.
const frontendUrl = stripTrailingSlash(
  process.env.FRONTEND_URL || 'http://localhost:4309',
);
const siweDomain = new URL(baseUrl).host;
const chainId = Number(process.env.CHAIN_ID ?? config.chain.id);

// CORS allowlist — only FRONTEND_URL + CORS_EXTRA are trusted.
// Echoing arbitrary origins with credentials=true lets attacker pages
// issue authenticated cross-origin requests, which is a real vuln even
// if we don't use cookies (OAuth flow can; future endpoints may).
//
// Browser-equivalence note: `http://localhost:X` and `http://127.0.0.1:X` are
// distinct origins per the spec. We auto-add the loopback alias for any local
// frontend URL so dev doesn't need to explicitly configure both.
function withLoopbackAlias(url: string): string[] {
  if (!url) return [];
  try {
    const u = new URL(url);
    if (u.hostname === 'localhost') {
      return [url, url.replace('localhost', '127.0.0.1')];
    }
    if (u.hostname === '127.0.0.1') {
      return [url, url.replace('127.0.0.1', 'localhost')];
    }
  } catch {}
  return [url];
}
const CORS_ALLOWED = new Set<string>(
  [
    ...withLoopbackAlias(frontendUrl),
    ...withLoopbackAlias(baseUrl),
    ...(process.env.CORS_EXTRA?.split(',').map((s) => s.trim()).filter(Boolean) ?? []),
  ].filter(Boolean),
);

// Shutdown gate (must run before CORS so LB sees 503 immediately on
// drain start, not after a CORS preflight). Set when SIGINT/SIGTERM
// fires; from that moment on every request returns 503 while in-flight
// relayer tasks finish their receipt waits in the background.
let shuttingDown = false;
app.use('*', async (c, next) => {
  if (shuttingDown) {
    return c.json(
      {
        error: 'shutting_down',
        message: 'server is draining in-flight relayer tasks; retry shortly',
      },
      503,
    );
  }
  await next();
});

app.use('*', async (c, next) => {
  const origin = c.req.header('origin');
  if (origin && CORS_ALLOWED.has(origin)) {
    c.header('Access-Control-Allow-Origin', origin);
    c.header('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
    c.header('Access-Control-Allow-Headers', 'content-type,authorization');
    c.header('Access-Control-Allow-Credentials', 'true');
    c.header('Vary', 'Origin');
  }
  if (c.req.method === 'OPTIONS') return c.body(null, 204);
  await next();
});

// ─── IP allowlist for server-to-server endpoints ────────────────────
// When MCP_ALLOWED_IP_CIDRS is set (mainnet recommended:
// "160.79.104.0/21" — anthropic outbound per
// https://platform.claude.com/docs/en/api/ip-addresses), only allowlisted IPs can
// hit the OAuth server-to-server endpoints (DCR, token exchange, JWKS,
// discovery metadata) AND /mcp. Result: non-claude.ai clients can't even
// register a DCR client — the flow dies on step 1 with 403.
//
// Browser-driven endpoints stay open because users authenticate from
// their own home/office IPs:
//   - /authorize           (browser is sent here by claude.ai)
//   - /api/oauth/*         (consent UI fetches: session, siwe-verify, consent)
//   - /api/config          (frontend pages call this from any browser)
//   - frontend HTML routes (/, /connect, /revoke, /stickers, etc.)
//
// Unset (dev / local) → no restriction. In production this is almost
// certainly an oversight — log a loud warning at boot so it shows up in
// the operator's startup output even if they didn't audit .env.example.
const MCP_ALLOWED_IP_CIDRS_SERVER: string[] = (process.env.MCP_ALLOWED_IP_CIDRS ?? '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
if (MCP_ALLOWED_IP_CIDRS_SERVER.length === 0) {
  log.warn(
    'server',
    'MCP_ALLOWED_IP_CIDRS unset — /mcp, /register, /token, /jwks.json, ' +
      '/.well-known/* are open to any IP. Set MCP_ALLOWED_IP_CIDRS=160.79.104.0/21 ' +
      '(anthropic outbound) for production. This warning is fine in local dev.',
  );
}
const SERVER_GATED_PATHS = [
  '/register',
  '/token',
  '/jwks.json',
  '/.well-known/oauth-authorization-server',
  '/.well-known/oauth-protected-resource',
  '/mcp',
];
app.use('*', async (c, next) => {
  if (MCP_ALLOWED_IP_CIDRS_SERVER.length === 0) return next();
  const path = c.req.path;
  // Match exact path or trailing-segment for /mcp/* if it ever expands
  const gated = SERVER_GATED_PATHS.includes(path);
  if (!gated) return next();
  const ip = clientIp(c);
  const allowed = MCP_ALLOWED_IP_CIDRS_SERVER.some((cidr) => inCidr(ip, cidr));
  if (!allowed) {
    return c.json(
      { error: { code: 'forbidden', message: 'endpoint restricted to allowlisted IP ranges' } },
      403,
    );
  }
  await next();
});

// Mount MCP (JSON-RPC + RFC 9728 metadata) on the same process
app.route('/', mcpApp(baseUrl));
app.route(
  '/',
  oauthApp({
    baseUrl,
    frontendUrl,
    mcpResource: `${baseUrl}/mcp`,
    siweDomain,
    chainId,
  }),
);

function badRequest(msg: string, details?: unknown) {
  return { error: { code: 'invalid_input', message: msg, details } };
}

function fromErr(e: unknown) {
  if (e instanceof RelayerError) return { status: 400, body: { error: e.toJSON() } };
  const msg = e instanceof Error ? e.message : String(e);
  return { status: 500, body: { error: { code: 'internal', message: msg } } };
}

// Rate limits. In-memory; see backend/src/rate-limit.ts for rationale.
// Write endpoints key on wallet so one attacker IP can't shadow-ban a user,
// and per-wallet buckets align with our per-user cost model (one mint, one
// relayer nonce).
const ipWrite = { capacity: 30, windowMs: 60_000 };

// /api/config — static contract + chain config, publicly readable. After launch
// only changes on redeploy. Frontend (pages + OAuth signAuthorization) uses
// this for token / mintDelegate / chain. Admin probes via /api/config (200 = backend up).
app.get('/api/config', async (c) => {
  const [feeWei, consts] = await Promise.all([getFeeWei(), getTokenConsts()]);
  return c.json({
    ok: true,
    chain: config.chain.name,
    relayer: relayerAccount.address,
    token: config.token,
    mintDelegate: config.mintDelegate,
    feeWei: feeWei.toString(),
    // Token immutables. /api/status only returns dynamic counts; these come from here + cache.
    //   totalSupply(t) = baselineSupply + totalMints(t) × mintAmount
    //   remaining(t)   = maxTotalMints  - totalMints(t)
    //   slotsLeft(t)   = maxPerWallet   - slotsUsed(t)
    maxTotalMints: consts.maxTotalMints.toString(),
    mintAmount: consts.mintAmount.toString(),
    maxPerWallet: consts.maxPerWallet.toString(),
    baselineSupply: consts.baselineSupply.toString(),
    maxSupply: consts.maxSupply.toString(),
  });
});

// ─── /health ─────────────────────────────────────────────────────────────
// Liveness + readiness probe for upstream monitors (CF Health Check,
// UptimeRobot, k8s liveness, etc.). Three checks run in parallel:
//   - rpc:              publicClient can fetch the latest block number
//   - sqlite:           OAuth store db handle responds to SELECT 1
//   - relayer_balance:  relayer wallet ETH ≥ RELAYER_MIN_BALANCE_ETH
//                       (omitted if env unset → check always passes)
//
// Result is cached for 5s so a polling monitor doesn't translate to one
// RPC call per poll. Open endpoint (no auth, not on IP allowlist) — that's
// the point of a liveness probe.
const HEALTH_MIN_RELAYER_ETH = process.env.RELAYER_MIN_BALANCE_ETH
  ? parseFloat(process.env.RELAYER_MIN_BALANCE_ETH)
  : null;
if (HEALTH_MIN_RELAYER_ETH === null) {
  log.warn(
    'server',
    'RELAYER_MIN_BALANCE_ETH unset — /health will not 503 when the relayer ' +
      'wallet runs low on ETH. Set this (e.g. 0.05) so upstream monitoring ' +
      'pages on-call before mints start failing. This warning is fine in local dev.',
  );
}
const HEALTH_CACHE_MS = 5_000;
let healthCache: { body: unknown; status: 200 | 503; expiresAt: number } | null = null;

app.get('/health', async (c) => {
  const now = Date.now();
  if (healthCache && healthCache.expiresAt > now) {
    return c.json(healthCache.body, healthCache.status);
  }

  const [rpc, db, balance] = await Promise.allSettled([
    publicClient.getBlockNumber(),
    Promise.resolve().then(() => pingOauthDb()),
    publicClient.getBalance({ address: relayerAccount.address }),
  ]);

  type Check = { ok: boolean; detail?: unknown };
  const rpcCheck: Check = rpc.status === 'fulfilled'
    ? { ok: true, detail: { block: rpc.value.toString() } }
    : { ok: false, detail: String(rpc.reason).slice(0, 200) };
  const sqliteCheck: Check = db.status === 'fulfilled'
    ? { ok: true }
    : { ok: false, detail: String(db.reason).slice(0, 200) };
  const balanceCheck: Check = balance.status === 'fulfilled'
    ? (() => {
        const eth = Number(balance.value) / 1e18;
        const ok = HEALTH_MIN_RELAYER_ETH === null ? true : eth >= HEALTH_MIN_RELAYER_ETH;
        return {
          ok,
          detail: HEALTH_MIN_RELAYER_ETH === null
            ? { eth: eth.toFixed(6) }
            : { eth: eth.toFixed(6), threshold_eth: HEALTH_MIN_RELAYER_ETH },
        };
      })()
    : { ok: false, detail: String(balance.reason).slice(0, 200) };

  const checks = { rpc: rpcCheck, sqlite: sqliteCheck, relayer_balance: balanceCheck };
  const ok = rpcCheck.ok && sqliteCheck.ok && balanceCheck.ok;
  // Metrics block: informational, never affects ok. Lets monitoring graph
  // queue saturation without scraping a separate /metrics endpoint.
  const qs = queueStats();
  const metrics = {
    queue: {
      in_flight: qs.inFlight,
      max: qs.max,
      utilization_pct: Math.round((qs.inFlight / qs.max) * 100),
      distinct_callers: qs.distinctKeys,
      largest_caller: qs.largestPerKey,
      per_caller_max: qs.perKeyMax,
    },
  };
  const body = { ok, checks, metrics };
  const status = ok ? 200 : 503;
  healthCache = { body, status, expiresAt: now + HEALTH_CACHE_MS };
  return c.json(body, status);
});

// Note: no /api/status — frontend reads chain directly via wallet RPC + Multicall3 (lib/useOnchainStatus.ts).
// Backend no longer proxies read-only view calls. The only remaining write path is /api/revoke (user signs
// reverse authorization, relayer sends — because user may want to revoke when EOA already has no ETH).
// Activation path uses user-self-sent type-4 tx.

// NOTE: no /api/pending-auth, no /api/activate. Users self-send tx to activate delegation:
// frontend goes through wallet eth_sendTransaction({ authorizationList: [auth], to: self, data: sync() }).
// User pays activation tx gas themselves (~30k), but has full control + no nonce drift silent-skip
// edge case. Backend no longer accepts / sends type-4 tx, no sqlite buffering needed.

// Revoke delegation (user-signed authorization → 0x0).
// Single IP-keyed limit. The previous wallet-keyed limit trusted a
// caller-controlled body field (userAddress) for the bucket key — an
// attacker could grief any victim by pre-filling their bucket. Removed:
// IP limit alone is sufficient (revoke is a niche path, gas cost on the
// attacker's side is the real ceiling).
app.post(
  '/api/revoke',
  rateLimit('revoke-ip', ipWrite, byIp),
  async (c) => {
  let body: { userAddress?: string; authorization?: SignedAuthorization };
  try {
    body = await c.req.json();
  } catch {
    return c.json(badRequest('invalid json'), 400);
  }

  const { userAddress, authorization } = body;
  if (!userAddress || !isAddress(userAddress)) return c.json(badRequest('invalid userAddress'), 400);
  if (!authorization || typeof authorization !== 'object') {
    return c.json(badRequest('missing authorization'), 400);
  }

  try {
    const normalized = {
      ...authorization,
      chainId: Number(authorization.chainId),
      nonce: Number(authorization.nonce),
      ...((authorization as any).v !== undefined ? { v: BigInt((authorization as any).v) } : {}),
      ...((authorization as any).yParity !== undefined
        ? { yParity: Number((authorization as any).yParity) }
        : {}),
    } as SignedAuthorization;

    const result = await revoke({ userAddress: userAddress as Address, authorization: normalized });
    return c.json({ txHash: result.txHash, codeAfter: result.codeAfter ?? null });
  } catch (e) {
    const { status, body } = fromErr(e);
    return c.json(body, status as 400 | 500);
  }
});

// NOTE: mint has no public HTTP endpoint by design.
// Only the MCP tool `token_mint` (OAuth JWT-gated) can trigger mint via the
// relayer. The web app does activation only; mint lives behind claude.ai.

// Graceful shutdown:
//   1. Flip `shuttingDown` (the early middleware returns 503 from now on,
//      so the LB takes us out of rotation immediately).
//   2. Poll the relayer queue until it's empty or the timeout fires.
//      In-flight receipt waits keep running while the event loop is alive.
//   3. Close sqlite (releases WAL lock, flushes pending journal data).
//   4. process.exit. Without close-first, a SIGTERM mid-write can leave
//      a `-wal`/`-shm` companion file that blocks the next start.
// Handler is idempotent; multiple signals collapse to a single drain.
const SHUTDOWN_TIMEOUT_MS = Number(process.env.SHUTDOWN_TIMEOUT_MS ?? 25_000);
async function shutdown(signal: string): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  log.info('server', `${signal} — draining (max ${SHUTDOWN_TIMEOUT_MS}ms)`);
  const start = Date.now();
  while (queueStats().inFlight > 0 && Date.now() - start < SHUTDOWN_TIMEOUT_MS) {
    await new Promise((r) => setTimeout(r, 200));
  }
  const remaining = queueStats().inFlight;
  if (remaining > 0) {
    log.warn('server', `forced exit with ${remaining} in-flight tasks (drain timed out)`);
  } else {
    log.info('server', `drain complete in ${Date.now() - start}ms`);
  }
  closeOauthDb();
  process.exit(0);
}
process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));


// Pre-warm immutables (FEE_WEI etc.) so the first request doesn't read on-the-fly.
// Failure = config / RPC issue; let the server crash directly, don't bring up broken.
await prewarmImmutables();

const port = config.port;
log.info('server', 'relayer listening', {
  port,
  chain: config.chain.name,
  relayer: relayerAccount.address,
  token: config.token,
  delegate: config.mintDelegate,
  feePerSlotWei: (await getFeeWei()).toString(),
});

// Default to loopback so a fresh `bun run src/server.ts` is not exposed
// to anyone on the LAN/public internet. Production deployments behind a
// same-host reverse proxy (cloudflared, nginx) work as-is. To deliberately
// expose the backend (direct public bind, multi-host LAN dev), set
// HOST=0.0.0.0 — that's the operator opting in, not the default.
const hostname = process.env.HOST ?? '127.0.0.1';
log.info('server', 'binding', { hostname, port });

export default { port, hostname, fetch: app.fetch };
