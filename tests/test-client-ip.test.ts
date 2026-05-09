/**
 * clientIp() peer-aware derivation tests.
 *
 * Pins the A1 security invariant: proxy headers (cf-connecting-ip,
 * x-forwarded-for) are trusted ONLY when the connecting socket peer
 * is loopback (i.e. same-host reverse proxy). Public-facing peers
 * cannot spoof their way past the IP allowlist or per-IP rate limit
 * by setting a fake header.
 *
 * Without these tests, a future refactor of clientIp() could silently
 * regress the A1 fix and only be caught by an integration test that
 * runs the full stack — too late.
 */

import { test, expect } from 'bun:test';
import { clientIp, byIpUnlessTrusted } from '../src/rate-limit.ts';

type CtxOpts = { peer?: string; cfHeader?: string; xff?: string };

/** Minimal Hono Context shape that satisfies clientIp's reads. */
function makeCtx(opts: CtxOpts): any {
  return {
    env: opts.peer
      ? { requestIP: () => ({ address: opts.peer }) }
      : undefined,
    req: {
      raw: {} as Request,
      header: (name: string) => {
        const lower = name.toLowerCase();
        if (lower === 'cf-connecting-ip') return opts.cfHeader;
        if (lower === 'x-forwarded-for') return opts.xff;
        return undefined;
      },
    },
  };
}

test('loopback peer + cf-connecting-ip → uses cf header', () => {
  expect(clientIp(makeCtx({ peer: '127.0.0.1', cfHeader: '8.8.8.8' }))).toBe('8.8.8.8');
});

test('loopback peer + x-forwarded-for → uses xff first hop', () => {
  expect(
    clientIp(makeCtx({ peer: '127.0.0.1', xff: '8.8.8.8, 10.0.0.1, 10.0.0.2' })),
  ).toBe('8.8.8.8');
});

test('loopback peer with both headers: cf-connecting-ip takes precedence', () => {
  expect(
    clientIp(makeCtx({ peer: '127.0.0.1', cfHeader: '1.1.1.1', xff: '2.2.2.2' })),
  ).toBe('1.1.1.1');
});

test('loopback peer with no proxy headers → returns the loopback peer itself', () => {
  expect(clientIp(makeCtx({ peer: '127.0.0.1' }))).toBe('127.0.0.1');
});

test('IPv6 loopback (::1) is treated as loopback', () => {
  expect(clientIp(makeCtx({ peer: '::1', cfHeader: '8.8.8.8' }))).toBe('8.8.8.8');
});

test('IPv4-mapped IPv6 loopback (::ffff:127.0.0.1) is treated as loopback', () => {
  expect(
    clientIp(makeCtx({ peer: '::ffff:127.0.0.1', cfHeader: '8.8.8.8' })),
  ).toBe('8.8.8.8');
});

test('entire 127.0.0.0/8 is treated as loopback', () => {
  expect(clientIp(makeCtx({ peer: '127.0.0.5', cfHeader: '8.8.8.8' }))).toBe('8.8.8.8');
  expect(clientIp(makeCtx({ peer: '127.255.255.255', cfHeader: '8.8.8.8' }))).toBe('8.8.8.8');
});

test('A1 SECURITY: public peer + spoofed cf-connecting-ip → uses peer, ignores header', () => {
  // An attacker hits a directly-exposed backend with a header claiming
  // to be in the trusted CIDR (160.79.104.0/21). The backend MUST
  // ignore the header and use the real socket peer.
  expect(
    clientIp(makeCtx({ peer: '8.8.8.8', cfHeader: '160.79.104.1' })),
  ).toBe('8.8.8.8');
});

test('A1 SECURITY: public peer + spoofed x-forwarded-for → uses peer, ignores header', () => {
  expect(
    clientIp(makeCtx({ peer: '8.8.8.8', xff: '160.79.104.1' })),
  ).toBe('8.8.8.8');
});

test('A1 SECURITY: public peer + both spoofed headers → uses peer', () => {
  expect(
    clientIp(makeCtx({ peer: '203.0.113.1', cfHeader: '127.0.0.1', xff: '127.0.0.1' })),
  ).toBe('203.0.113.1');
});

test('no peer (raw test context with no Bun server) → "unknown"', () => {
  expect(clientIp(makeCtx({}))).toBe('unknown');
});

test('byIpUnlessTrusted: returns the IP when no trusted CIDRs configured', async () => {
  // test-env.ts does not set MCP_ALLOWED_IP_CIDRS, so the trusted set is
  // empty → no IP is "trusted" → byIpUnlessTrusted returns the IP for
  // every caller.
  const result = await byIpUnlessTrusted(makeCtx({ peer: '160.79.104.1' }));
  expect(result).toBe('160.79.104.1');
});
