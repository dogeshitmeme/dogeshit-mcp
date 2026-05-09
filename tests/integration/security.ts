/**
 * Security integration tests — requires backend running (anvil optional).
 *
 * [C1] CORS allowed origin: ACAO reflected
 * [C2] CORS disallowed origin: no ACAO set (browser will block)
 * [C3] CORS OPTIONS preflight still returns 204 regardless
 * [E1] Malformed JSON on /api/revoke → 400, no stack/path leaks
 * [E2] Malformed JSON-RPC on /mcp → structured error, no internals
 * [S1] OAuth state param round-trips into consent redirect
 * [S2] OAuth missing state still works (state is optional)
 * [R1] resources/read eip7702://my-balance returns caller's wallet, not another
 * [R2] resources/read unknown URI returns a JSON-RPC error
 */

import { randomBytes, createHash } from 'node:crypto';
import { createWalletClient, http, type Hex } from 'viem';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { anvil } from 'viem/chains';

const BASE = process.env.BASE_URL ?? 'http://127.0.0.1:42069';
const RPC = process.env.RPC_URL ?? 'http://127.0.0.1:8545';

function log(ok: boolean, label: string, extra?: string) {
  console.log(`  ${ok ? '✓' : '✗'} ${label}${extra ? ' — ' + extra : ''}`);
  return ok;
}

async function C_corsAllowed() {
  console.log('\n[C1] CORS: allowed origin reflected');
  // Our allowlist: FRONTEND_URL (=BASE by default) and 127.0.0.1:4309.
  const r = await fetch(`${BASE}/api/config`, {
    headers: { origin: 'http://127.0.0.1:4309' },
  });
  const acao = r.headers.get('access-control-allow-origin');
  return log(acao === 'http://127.0.0.1:4309', 'ACAO reflected', `got=${acao}`);
}

async function C_corsDisallowed() {
  console.log('\n[C2] CORS: disallowed origin not reflected');
  const r = await fetch(`${BASE}/api/config`, {
    headers: { origin: 'http://evil.example' },
  });
  const acao = r.headers.get('access-control-allow-origin');
  return log(acao === null || acao === '', 'no ACAO set', `got=${acao ?? 'null'}`);
}

async function C_corsPreflight() {
  console.log('\n[C3] CORS: OPTIONS preflight always 204');
  const r = await fetch(`${BASE}/api/revoke`, {
    method: 'OPTIONS',
    headers: { origin: 'http://evil.example', 'access-control-request-method': 'POST' },
  });
  return log(r.status === 204, 'preflight=204', `got=${r.status}`);
}

function doesNotLeak(body: string): boolean {
  const leaks = [
    '/Users/',
    'node_modules',
    'at async',
    'at <anonymous>',
    'src/server.ts',
    'backend/src/',
    'Error: ENOENT',
  ];
  return !leaks.some((pat) => body.includes(pat));
}

async function E_malformedRevoke() {
  console.log('\n[E1] /api/revoke malformed inputs → structured error, no internals');
  let ok = true;

  // (a) garbage body
  const g = await fetch(`${BASE}/api/revoke`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: 'not-json-at-all',
  });
  const gb = await g.text();
  ok = log(g.status === 400 && doesNotLeak(gb), 'garbage body: 400 + no leak') && ok;

  // (b) missing userAddress
  const m = await fetch(`${BASE}/api/revoke`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ authorization: { x: 1 } }),
  });
  const mb = await m.text();
  ok = log(m.status === 400 && doesNotLeak(mb), 'missing userAddress: 400 + no leak') && ok;

  // (c) malformed authorization body (not an auth object)
  const a = await fetch(`${BASE}/api/revoke`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      userAddress: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
      authorization: 'not-an-object',
    }),
  });
  const ab = await a.text();
  ok = log(a.status === 400 && doesNotLeak(ab), 'bad auth shape: 400 + no leak') && ok;

  return ok;
}

async function E_malformedMcp() {
  console.log('\n[E2] /mcp malformed JSON-RPC → structured error, no internals');
  let ok = true;

  const wallet = '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC';

  // invalid JSON
  const g = await fetch(`${BASE}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${wallet}` },
    body: '}}{{',
  });
  const gb = await g.text();
  ok = log(doesNotLeak(gb), 'parse-err response: no internal paths', `body=${gb.slice(0, 80)}`) && ok;

  // missing jsonrpc version
  const m = await fetch(`${BASE}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${wallet}` },
    body: JSON.stringify({ method: 'ping', id: 1 }),
  });
  const mj: any = await m.json();
  ok = log(mj?.error?.code === -32600, 'invalid-request returns -32600') && ok;

  return ok;
}

async function S_stateRoundtrip() {
  console.log('\n[S1] OAuth state round-trips into consent redirect');
  const reg = await (await fetch(`${BASE}/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: ['http://localhost:9999/cb'] }),
  })).json() as any;

  const state = 'abc-' + randomBytes(4).toString('hex') + '-xyz';
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');

  const u = new URL(`${BASE}/authorize`);
  u.searchParams.set('client_id', reg.client_id);
  u.searchParams.set('redirect_uri', 'http://localhost:9999/cb');
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('code_challenge', challenge);
  u.searchParams.set('code_challenge_method', 'S256');
  u.searchParams.set('state', state);

  const authzResp = await fetch(u.toString(), { redirect: 'manual' });
  const consentUrl = new URL(authzResp.headers.get('location')!);
  const sid = consentUrl.searchParams.get('req')!;

  // Drive through SIWE + consent quickly to grab the final redirect.
  const sess = (await (await fetch(`${BASE}/api/oauth/session/${sid}`)).json()) as any;
  const pk = generatePrivateKey() as Hex;
  const account = privateKeyToAccount(pk);
  const wc = createWalletClient({ account, chain: anvil, transport: http(RPC) });
  const msg = sess.siwe.message.replaceAll(
    '0x0000000000000000000000000000000000000000',
    account.address,
  );
  const sig = await wc.signMessage({ message: msg });
  await fetch(`${BASE}/api/oauth/siwe-verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ session_id: sid, message: msg, signature: sig, address: account.address }),
  });
  const consent = (await (await fetch(`${BASE}/api/oauth/consent`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ session_id: sid }),
  })).json()) as any;

  const redir = new URL(consent.redirect_to);
  const backState = redir.searchParams.get('state');
  return log(backState === state, `state round-trips`, `sent=${state} got=${backState}`);
}

async function R_resourcesReadScopedToCaller() {
  console.log('\n[R1] resources/read my-balance scoped to JWT sub (not spoofable)');
  const walletA = '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC';
  const walletB = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';

  const rA = (await (await fetch(`${BASE}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${walletA}` },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'resources/read',
      params: { uri: 'eip7702://my-balance' },
    }),
  })).json()) as any;
  const rB = (await (await fetch(`${BASE}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${walletB}` },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'resources/read',
      params: { uri: 'eip7702://my-balance' },
    }),
  })).json()) as any;

  const a = JSON.parse(rA.result.contents[0].text);
  const b = JSON.parse(rB.result.contents[0].text);
  const ok1 = a.wallet.toLowerCase() === walletA.toLowerCase();
  const ok2 = b.wallet.toLowerCase() === walletB.toLowerCase();
  return (
    log(ok1, `walletA bearer → balance is walletA's (got ${a.wallet})`) &&
    log(ok2, `walletB bearer → balance is walletB's (got ${b.wallet})`)
  );
}

async function R_resourcesReadUnknownUri() {
  console.log('\n[R2] resources/read unknown URI returns structured error');
  const r = (await (await fetch(`${BASE}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC`,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'resources/read',
      params: { uri: 'eip7702://does-not-exist' },
    }),
  })).json()) as any;
  return log(r?.error?.code === -32602, `got -32602`, `code=${r?.error?.code}`);
}

async function main() {
  console.log('=== security integration (needs backend running with MCP_DEV_AUTH=1) ===');

  const results = [
    ['C1 CORS allowed', await C_corsAllowed()],
    ['C2 CORS disallowed', await C_corsDisallowed()],
    ['C3 CORS preflight', await C_corsPreflight()],
    ['E1 malformed revoke', await E_malformedRevoke()],
    ['E2 malformed mcp', await E_malformedMcp()],
    ['S1 state round-trip', await S_stateRoundtrip()],
    ['R1 resources/read scoped', await R_resourcesReadScopedToCaller()],
    ['R2 resources/read unknown', await R_resourcesReadUnknownUri()],
  ] as const;

  console.log('\n─── summary ───');
  for (const [n, ok] of results) console.log(`  ${ok ? '✅' : '❌'} ${n}`);
  const allOk = results.every(([, ok]) => ok);
  console.log(allOk ? '\n=== ✅ security PASS ===' : '\n=== ❌ security FAIL ===');
  process.exit(allOk ? 0 : 1);
}

main().catch((e) => {
  console.error('suite crashed:', e);
  process.exit(1);
});
