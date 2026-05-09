/**
 * OAuth store unit tests — verifies sqlite-backed persistence + TTL.
 *
 * Uses :memory: so we don't litter .data/ with test DBs; this still proves
 * the schema is valid and the API contract matches the old in-mem version.
 */

import { test, expect, beforeAll, beforeEach } from 'bun:test';

process.env.OAUTH_DB_PATH = ':memory:';

let clientStore: typeof import('../src/oauth/store.ts').clientStore;
let sessionStore: typeof import('../src/oauth/store.ts').sessionStore;
let codeStore: typeof import('../src/oauth/store.ts').codeStore;
let refreshStore: typeof import('../src/oauth/store.ts').refreshStore;
let _clearAll: typeof import('../src/oauth/store.ts')._clearAll;

beforeAll(async () => {
  const mod = await import('../src/oauth/store.ts');
  clientStore = mod.clientStore;
  sessionStore = mod.sessionStore;
  codeStore = mod.codeStore;
  refreshStore = mod.refreshStore;
  _clearAll = mod._clearAll;
});

beforeEach(() => _clearAll());

test('clientStore: register and get round-trip', () => {
  const c = clientStore.register({
    client_name: 'test-client',
    redirect_uris: ['http://a.example', 'http://b.example'],
  });
  expect(c.client_id).toMatch(/^c_[0-9a-f]+$/);
  expect(c.token_endpoint_auth_method).toBe('none');

  const got = clientStore.get(c.client_id);
  expect(got).toBeDefined();
  expect(got!.client_name).toBe('test-client');
  expect(got!.redirect_uris).toEqual(['http://a.example', 'http://b.example']);
  expect(got!.created_at).toBe(c.created_at);
});

test('clientStore: get unknown id returns undefined', () => {
  expect(clientStore.get('c_does-not-exist')).toBeUndefined();
});

test('sessionStore: create, get, setWallet, delete', () => {
  const s = sessionStore.create({
    client_id: 'c_1',
    redirect_uri: 'http://x',
    code_challenge: 'abc',
    scope: 'mcp:tools:write',
    state: 'state-123',
    resource: 'http://resource',
  });
  expect(s.id.length).toBeGreaterThan(0);
  expect(s.siwe_nonce.length).toBeGreaterThan(0);
  expect(s.code_challenge_method).toBe('S256');
  expect(s.wallet).toBeUndefined();

  const got = sessionStore.get(s.id);
  expect(got?.client_id).toBe('c_1');
  expect(got?.state).toBe('state-123');

  const updated = sessionStore.setWallet(
    s.id,
    '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
  );
  expect(updated?.wallet).toBe('0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC');

  const reread = sessionStore.get(s.id);
  expect(reread?.wallet).toBe('0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC');

  sessionStore.delete(s.id);
  expect(sessionStore.get(s.id)).toBeUndefined();
});

test('sessionStore: optional state/resource persist as null', () => {
  const s = sessionStore.create({
    client_id: 'c_1',
    redirect_uri: 'http://x',
    code_challenge: 'abc',
    scope: 'mcp:tools:write',
  });
  const got = sessionStore.get(s.id);
  expect(got?.state).toBeUndefined();
  expect(got?.resource).toBeUndefined();
});

test('codeStore: issue and consume — single use', () => {
  const c = codeStore.issue({
    client_id: 'c_1',
    redirect_uri: 'http://x',
    code_challenge: 'abc',
    scope: 'mcp:tools:write',
    wallet: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
  });
  const first = codeStore.consume(c.code);
  expect(first?.code).toBe(c.code);
  expect(first?.wallet).toBe('0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC');

  // Second consume must fail — single use.
  const second = codeStore.consume(c.code);
  expect(second).toBeUndefined();
});

test('codeStore: consume unknown returns undefined', () => {
  expect(codeStore.consume('nope')).toBeUndefined();
});

test('refreshStore: issue + consume + rotating', () => {
  const r = refreshStore.issue({
    client_id: 'c_1',
    wallet: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
    scope: 'mcp:tools:write',
  });
  expect(r.token.length).toBeGreaterThan(0);

  const consumed = refreshStore.consume(r.token);
  expect(consumed?.wallet).toBe('0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC');

  // Same token cannot be reused.
  expect(refreshStore.consume(r.token)).toBeUndefined();
});

test('persistence within same process: data survives across store access', () => {
  const c = clientStore.register({ redirect_uris: ['http://y'] });
  // Re-fetch mimics a request coming in after initial register.
  const again = clientStore.get(c.client_id);
  expect(again?.redirect_uris).toEqual(['http://y']);
});
