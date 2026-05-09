import type { Context, MiddlewareHandler } from 'hono';
import { inCidr } from './cidr.ts';

/**
 * In-memory token-bucket rate limiter.
 *
 * Single-process only — state is lost on restart. That's acceptable (and
 * arguably desirable: restarts clear abuse state too, and sqlite persistence
 * would add IO on every hot path). If the backend ever scales horizontally
 * this needs to move to a shared store.
 *
 * Each bucket: {tokens, lastRefill}. Refill is continuous at capacity/windowMs.
 * On each request, refill based on elapsed time (capped), then try to consume 1.
 * Idle buckets are GC'd after 10 minutes to bound memory.
 */

type Bucket = { tokens: number; lastRefill: number };

const CLEANUP_INTERVAL_MS = 60_000;
const IDLE_TTL_MS = 10 * 60_000;

// Hot-reload safe: bun --hot re-evaluates this module, so we stash the
// bucket Map + cleanup timer on globalThis. Old timers were leaking each
// reload (pointing at orphaned Maps) — draining CPU and re-resetting
// rate-limit memory on every save. Now: Map + timer survive HMR.
const _slot = globalThis as unknown as {
  __rateLimitBuckets?: Map<string, Bucket>;
  __rateLimitTimer?: ReturnType<typeof setInterval>;
};
const buckets: Map<string, Bucket> = (_slot.__rateLimitBuckets ??= new Map());
if (_slot.__rateLimitTimer) clearInterval(_slot.__rateLimitTimer);
const cleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const [k, b] of buckets) {
    if (now - b.lastRefill > IDLE_TTL_MS) buckets.delete(k);
  }
}, CLEANUP_INTERVAL_MS);
cleanupTimer.unref?.();
_slot.__rateLimitTimer = cleanupTimer;

export type Limit = { capacity: number; windowMs: number };

export type ConsumeResult =
  | { allowed: true; remaining: number }
  | { allowed: false; retryAfterMs: number };

export function consume(name: string, key: string, limit: Limit): ConsumeResult {
  const bucketKey = `${name}:${key}`;
  const refillPerMs = limit.capacity / limit.windowMs;
  const now = Date.now();
  let b = buckets.get(bucketKey);
  if (!b) {
    b = { tokens: limit.capacity - 1, lastRefill: now };
    buckets.set(bucketKey, b);
    return { allowed: true, remaining: Math.floor(b.tokens) };
  }
  // `Math.max(0, ...)` guards against backward clock skew (NTP correction,
  // VM time-sync, manual time change). Without it a negative `elapsed`
  // would DECREASE tokens below the bucket's actual debt and falsely 429
  // legitimate callers until the bucket's "lastRefill" wall-clock catches
  // up. Forward skew is fine: it just refills faster (capped at capacity).
  const elapsed = Math.max(0, now - b.lastRefill);
  b.tokens = Math.min(limit.capacity, b.tokens + elapsed * refillPerMs);
  b.lastRefill = now;
  if (b.tokens < 1) {
    const retryAfterMs = Math.ceil((1 - b.tokens) / refillPerMs);
    return { allowed: false, retryAfterMs };
  }
  b.tokens -= 1;
  return { allowed: true, remaining: Math.floor(b.tokens) };
}

/**
 * Client IP, derived safely without trusting attacker-controlled headers.
 *
 * Algorithm: take the direct socket peer address (Bun exposes this via
 * `server.requestIP(req)`, surfaced as `c.env`). When the peer is loopback
 * we're behind a same-host reverse proxy or tunnel (cloudflared, nginx,
 * Caddy) — those processes set `cf-connecting-ip` / `x-forwarded-for` and
 * we trust them. When the peer is anything else, headers are
 * attacker-controlled and we use the raw socket address instead.
 *
 * This makes "no proxy at all" the safest default: a public-facing backend
 * sees real source IPs and ignores spoofed XFF headers without any env
 * configuration. Operators who put a proxy in front (CF tunnel, nginx)
 * automatically get the real client IP because the proxy connects locally.
 *
 * Returns 'unknown' only when the peer address is unavailable (e.g. unit
 * tests that construct a Request without a server context).
 */
export function clientIp(c: Context): string {
  const peer = (c.env as { requestIP?: (r: Request) => { address?: string } | null } | undefined)
    ?.requestIP?.(c.req.raw)?.address;
  if (peer && isLoopback(peer)) {
    const cf = c.req.header('cf-connecting-ip');
    if (cf) return cf.trim();
    const xff = c.req.header('x-forwarded-for');
    if (xff) return xff.split(',')[0]!.trim();
  }
  return peer ?? 'unknown';
}

function isLoopback(ip: string): boolean {
  if (ip === '::1' || ip === '::ffff:127.0.0.1') return true;
  return ip.startsWith('127.');
}

export type KeyExtractor = (c: Context) => string | null | Promise<string | null>;

export const byIp: KeyExtractor = (c) => clientIp(c);

// Trusted infra CIDRs from MCP_ALLOWED_IP_CIDRS (e.g. anthropic outbound
// 160.79.104.0/21 per https://platform.claude.com/docs/en/api/ip-addresses).
// Server-to-server endpoints (/register, /token, /mcp) that have many real
// users multiplexed behind a small IP set should use the `byIpUnlessTrusted`
// extractor below instead of `byIp` — otherwise every user shares one
// bucket and a popular launch self-DoSes.
const TRUSTED_IP_CIDRS: string[] = (process.env.MCP_ALLOWED_IP_CIDRS ?? '')
  .split(',').map((s) => s.trim()).filter(Boolean);

/**
 * Like `byIp`, but returns `null` (= skip rate limiting) when the IP is in
 * MCP_ALLOWED_IP_CIDRS. Intended for endpoints that claude.ai's server hits:
 * /register (DCR), /token (code → JWT), /mcp (tool calls). claude.ai's
 * outbound /21 is shared by all users — without this skip a popular launch
 * self-DoSes on a single shared IP bucket. Per-wallet rate limit
 * (MCP_SUB_LIMIT keyed on JWT sub) still applies to per-user abuse.
 */
export const byIpUnlessTrusted: KeyExtractor = (c) => {
  const ip = clientIp(c);
  if (TRUSTED_IP_CIDRS.some((cidr) => inCidr(ip, cidr))) return null;
  return ip;
};

function applyHeaders(c: Context, limit: Limit, r: ConsumeResult): void {
  c.header('X-RateLimit-Limit', String(limit.capacity));
  if (r.allowed) {
    c.header('X-RateLimit-Remaining', String(r.remaining));
  } else {
    c.header('X-RateLimit-Remaining', '0');
    c.header('Retry-After', String(Math.max(1, Math.ceil(r.retryAfterMs / 1000))));
  }
}

/** Hono middleware. Rejects with 429 + Retry-After when bucket is empty. */
export function rateLimit(name: string, limit: Limit, key: KeyExtractor): MiddlewareHandler {
  return async (c, next) => {
    const k = await key(c);
    if (!k) return next();
    const r = consume(name, k, limit);
    applyHeaders(c, limit, r);
    if (!r.allowed) {
      return c.json(
        {
          error: {
            code: 'rate_limited',
            message: 'too many requests',
            retryAfterMs: r.retryAfterMs,
          },
        },
        429,
      );
    }
    return next();
  };
}

/**
 * Post-auth helper for places where we must verify auth before keying the
 * limit (e.g. MCP keyed on JWT sub). Sets rate-limit headers and returns a
 * 429 Response if exceeded; otherwise returns null and the caller continues.
 */
export function enforce(
  c: Context,
  name: string,
  key: string,
  limit: Limit,
): Response | null {
  const r = consume(name, key, limit);
  applyHeaders(c, limit, r);
  if (r.allowed) return null;
  return c.json(
    {
      error: {
        code: 'rate_limited',
        message: 'too many requests',
        retryAfterMs: r.retryAfterMs,
      },
    },
    429,
  );
}

export function _resetBuckets(): void {
  buckets.clear();
}
