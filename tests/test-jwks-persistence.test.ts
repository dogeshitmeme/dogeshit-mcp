/**
 * JWKS persistence — verifies the signing key survives a process restart.
 *
 * Contract: ensureKey() persists the kid + private JWK to sqlite on first
 * generation; subsequent calls (across in-memory cache resets) load the
 * same key from sqlite. This is what keeps outstanding access tokens valid
 * across deploys, instead of forcing every claude.ai session to refresh.
 */

import { test, expect, beforeAll, beforeEach } from 'bun:test';

process.env.OAUTH_DB_PATH = ':memory:';

let ensureKey: typeof import('../src/oauth/jwks.ts').ensureKey;
let issueAccessToken: typeof import('../src/oauth/jwks.ts').issueAccessToken;
let verifyAccessToken: typeof import('../src/oauth/jwks.ts').verifyAccessToken;
let _resetCache: typeof import('../src/oauth/jwks.ts')._resetCache;
let _clearAll: typeof import('../src/oauth/store.ts')._clearAll;

beforeAll(async () => {
  const jwks = await import('../src/oauth/jwks.ts');
  ensureKey = jwks.ensureKey;
  issueAccessToken = jwks.issueAccessToken;
  verifyAccessToken = jwks.verifyAccessToken;
  _resetCache = jwks._resetCache;
  const store = await import('../src/oauth/store.ts');
  _clearAll = store._clearAll;
});

beforeEach(() => {
  _clearAll();
  _resetCache();
});

test('ensureKey: first call generates a kid', async () => {
  const k = await ensureKey();
  expect(k.kid).toMatch(/^[0-9a-f]{16}$/);
  expect(k.jwk.kid).toBe(k.kid);
  expect(k.jwk.alg).toBe('ES256');
  expect(k.jwk.use).toBe('sig');
  // Public JWK must NOT carry the private scalar.
  expect((k.jwk as { d?: string }).d).toBeUndefined();
});

test('ensureKey: same kid after in-memory cache reset (sqlite load path)', async () => {
  const first = await ensureKey();
  _resetCache();
  const second = await ensureKey();
  expect(second.kid).toBe(first.kid);
  expect(second.jwk).toEqual(first.jwk);
});

test('access token signed pre-restart still verifies post-restart', async () => {
  await ensureKey();
  const token = await issueAccessToken({
    issuer: 'https://example.test',
    audience: 'https://example.test/mcp',
    subject: '0x000000000000000000000000000000000000dead',
    clientId: 'c_test',
    scope: 'mcp:tools',
    ttlSeconds: 60,
  });

  // Simulate process restart: in-memory key gone, sqlite row remains.
  _resetCache();

  const v = await verifyAccessToken(token, {
    issuer: 'https://example.test',
    audience: 'https://example.test/mcp',
  });
  expect(v.wallet).toBe('0x000000000000000000000000000000000000dead');
  expect(v.client_id).toBe('c_test');
});

test('ensureKey: fresh DB generates a new kid (different from a wiped predecessor)', async () => {
  const first = await ensureKey();
  _clearAll();
  _resetCache();
  const second = await ensureKey();
  expect(second.kid).not.toBe(first.kid);
});
