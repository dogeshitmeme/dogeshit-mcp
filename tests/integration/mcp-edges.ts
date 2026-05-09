/**
 * MCP + OAuth edge-case integration tests (bun, needs backend running
 * with MCP_DEV_AUTH=1 for the token_mint input validation cases).
 *
 * Covers:
 *   [V1] token_mint with count < 1 (e.g. 0, -5) rejected
 *   [V2] token_mint with count > 10 rejected
 *   [V3] token_mint with count as string rejected
 *   [V4] token_mint with count as float (1.5) rejected
 *   [V5] unknown tool name returns unknown_tool
 *   [V6] tools/call with missing name returns error
 *   [R1] refresh_token single-use: same token consumed twice → 2nd fails
 *   [R2] refresh_token race: two concurrent /token calls → exactly one wins
 *   [P1] pending-auth race: concurrent token_mint pop → exactly one wins
 *   [P2] /api/pending-auth rejects an auth targeting a non-mintDelegate addr
 *
 * Not covered here (blocked on anvil estimateGas bug with delegated EOAs):
 *   post-activation mint flow. That's tested in test-attack.ts via
 *   fresh wallets funded BEFORE delegation.
 */

import {
  createWalletClient,
  createPublicClient,
  http,
  parseEther,
  type Hex,
} from 'viem';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { anvil } from 'viem/chains';
import { randomBytes, createHash } from 'node:crypto';

const RPC = process.env.RPC_URL ?? 'http://127.0.0.1:8545';
const BASE = process.env.BASE_URL ?? 'http://127.0.0.1:42069';
const MINT_DELEGATE = process.env.MINT_DELEGATE_ADDRESS as `0x${string}`;

if (!MINT_DELEGATE) {
  console.error('Missing MINT_DELEGATE_ADDRESS');
  process.exit(1);
}

const DEPLOYER_PK = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80' as Hex;
const pc = createPublicClient({ chain: anvil, transport: http(RPC) });

async function freshFundedWallet(eth = '0.05') {
  const pk = generatePrivateKey();
  const account = privateKeyToAccount(pk);
  const deployer = privateKeyToAccount(DEPLOYER_PK);
  const dc = createWalletClient({ account: deployer, chain: anvil, transport: http(RPC) });
  const h = await dc.sendTransaction({ to: account.address, value: parseEther(eth), gas: 100000n });
  await pc.waitForTransactionReceipt({ hash: h });
  return { pk, account };
}

async function mcpCall(wallet: `0x${string}`, method: string, params: unknown): Promise<any> {
  const r = await fetch(`${BASE}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${wallet}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  return r.json();
}

function extract(res: any): any {
  if (res?.error) return { error: res.error };
  const txt = res?.result?.content?.[0]?.text;
  if (typeof txt !== 'string') return res?.result ?? res;
  try {
    return JSON.parse(txt);
  } catch {
    return txt;
  }
}

async function V_countBounds() {
  console.log('\n[V] token_mint input validation');
  const wallet = '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' as `0x${string}`;

  const cases: Array<{ label: string; count: unknown; expectCode: string }> = [
    { label: 'count = 0', count: 0, expectCode: 'invalid_input' },
    { label: 'count = -5', count: -5, expectCode: 'invalid_input' },
    { label: 'count = 11', count: 11, expectCode: 'invalid_input' },
    { label: 'count = 9999', count: 9999, expectCode: 'invalid_input' },
    { label: 'count = "1" (string)', count: '1', expectCode: 'invalid_input' },
    { label: 'count = 1.5 (float)', count: 1.5, expectCode: 'invalid_input' },
    { label: 'count = null', count: null, expectCode: 'invalid_input' },
  ];

  let allOk = true;
  for (const c of cases) {
    const res = await mcpCall(wallet, 'tools/call', {
      name: 'token_mint',
      arguments: { count: c.count },
    });
    const body = extract(res);
    const code = body?.error?.code;
    const ok = code === c.expectCode;
    console.log(`  ${ok ? '✓' : '✗'} ${c.label}: code=${code}`);
    if (!ok) allOk = false;
  }
  return allOk;
}

async function V_unknownTool() {
  console.log('\n[V] unknown tool + missing name');
  const wallet = '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' as `0x${string}`;

  const u = extract(await mcpCall(wallet, 'tools/call', { name: 'token_launder_money', arguments: {} }));
  const ok1 = u?.error?.code === 'unknown_tool';
  console.log(`  ${ok1 ? '✓' : '✗'} unknown tool: code=${u?.error?.code}`);

  const m = await mcpCall(wallet, 'tools/call', { arguments: {} });
  // /mcp JSON-RPC error branch (code -32602), not in content
  const ok2 = m?.error?.code === -32602;
  console.log(`  ${ok2 ? '✓' : '✗'} missing name: rpc code=${m?.error?.code}`);

  return ok1 && ok2;
}

// pending-auth tests (P1 concurrent pop, P2 wrong target) removed: under
// the user-self-submit model there's no backend stash to test. Wallet-side
// validation of delegate target is the user's responsibility (their wallet
// shows the target before signing).

// ── Refresh token rotation race — needs real OAuth flow ───────────
async function R_refreshRotation() {
  console.log('\n[R] refresh_token: single-use + concurrent rotation');

  // Full mini-OAuth flow to obtain a refresh_token.
  const reg = await fetch(`${BASE}/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: ['http://localhost:9999/callback'] }),
  });
  const client = (await reg.json()) as any;
  const { account } = await freshFundedWallet();
  const codeVerifier = randomBytes(32).toString('base64url');
  const codeChallenge = createHash('sha256').update(codeVerifier).digest('base64url');
  const state = randomBytes(8).toString('hex');

  const authz = new URL(`${BASE}/authorize`);
  authz.searchParams.set('client_id', client.client_id);
  authz.searchParams.set('redirect_uri', 'http://localhost:9999/callback');
  authz.searchParams.set('response_type', 'code');
  authz.searchParams.set('code_challenge', codeChallenge);
  authz.searchParams.set('code_challenge_method', 'S256');
  authz.searchParams.set('state', state);

  const authzResp = await fetch(authz.toString(), { redirect: 'manual' });
  const consentUrl = new URL(authzResp.headers.get('location')!);
  const sessionId = consentUrl.searchParams.get('req')!;

  const sess = (await (await fetch(`${BASE}/api/oauth/session/${sessionId}`)).json()) as any;
  const siweMsg = sess.siwe.message.replaceAll('0x0000000000000000000000000000000000000000', account.address);

  const wc = createWalletClient({ account, chain: anvil, transport: http(RPC) });
  const sig = await wc.signMessage({ message: siweMsg });
  await fetch(`${BASE}/api/oauth/siwe-verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      session_id: sessionId,
      message: siweMsg,
      signature: sig,
      address: account.address,
    }),
  });
  const consent = (await (
    await fetch(`${BASE}/api/oauth/consent`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ session_id: sessionId }),
    })
  ).json()) as any;
  const authCode = new URL(consent.redirect_to).searchParams.get('code')!;

  const tokenRes = (await (
    await fetch(`${BASE}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: authCode,
        redirect_uri: 'http://localhost:9999/callback',
        client_id: client.client_id,
        code_verifier: codeVerifier,
      }),
    })
  ).json()) as any;
  const rt = tokenRes.refresh_token;
  if (!rt) {
    console.log('  ✗ no refresh_token from initial exchange');
    return false;
  }

  // [R1] Consume once — expect success + new refresh_token.
  const refresh1 = (await (
    await fetch(`${BASE}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt }),
    })
  ).json()) as any;
  const ok1 = !!refresh1.access_token && refresh1.refresh_token !== rt;
  console.log(`  ${ok1 ? '✓' : '✗'} [R1] first consume ok, new rt issued`);

  // Replay the same rt → must fail (400).
  const replay = await fetch(`${BASE}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt }),
  });
  const ok2 = replay.status === 400;
  console.log(`  ${ok2 ? '✓' : '✗'} [R1] replay of consumed rt rejected (status=${replay.status})`);

  // [R2] Concurrent race on the freshly-issued rt.
  const rt2 = refresh1.refresh_token;
  const [ra, rb] = await Promise.all([
    fetch(`${BASE}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt2 }),
    }).then((r) => r.json() as Promise<any>),
    fetch(`${BASE}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt2 }),
    }).then((r) => r.json() as Promise<any>),
  ]);
  const wins = [ra, rb].filter((r: any) => r.access_token).length;
  const losses = [ra, rb].filter((r: any) => r.error === 'invalid_grant').length;
  const ok3 = wins === 1 && losses === 1;
  console.log(`  ${ok3 ? '✓' : '✗'} [R2] concurrent rotate: wins=${wins} losses=${losses}`);

  return ok1 && ok2 && ok3;
}

async function main() {
  console.log('=== MCP + OAuth edge cases ===');

  const results = [
    ['V token_mint count bounds', await V_countBounds()],
    ['V unknown-tool + missing-name', await V_unknownTool()],
    ['R1+R2 refresh rotation + race', await R_refreshRotation()],
  ] as const;

  console.log('\n─── summary ───');
  for (const [name, ok] of results) console.log(`  ${ok ? '✅' : '❌'} ${name}`);
  const allOk = results.every(([, ok]) => ok);
  console.log(allOk ? '\n=== ✅ edge-case PASS ===' : '\n=== ❌ edge-case FAIL ===');
  process.exit(allOk ? 0 : 1);
}

main().catch((e) => {
  console.error('edge-case suite crashed:', e);
  process.exit(1);
});
