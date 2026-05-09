/**
 * Phase 3a: MCP-level integration test.
 *
 * Prereq:
 *   1. anvil --hardfork prague
 *   2. forge script Deploy.s.sol
 *   3. bun run src/server.ts (separate terminal)
 *   4. bun run tests/integration/mcp.ts
 *
 * This simulates the claude.ai client:
 *   - Calls /.well-known/oauth-protected-resource (RFC 9728)
 *   - Hits /mcp without auth → expects 401 with WWW-Authenticate
 *   - Auths with Bearer 0xWALLETADDRESS (dev-mode shortcut for real JWT)
 *   - initialize → tools/list → resources/list → tools/call
 *
 * Note: token_mint will fail until the user has signed an EIP-7702 authorization.
 * We simulate that step by calling the relayer HTTP /activate endpoint directly.
 */

import { createWalletClient, http, parseEther, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { anvil } from 'viem/chains';

const MCP_URL = process.env.MCP_URL ?? 'http://127.0.0.1:42069';
const RPC = process.env.RPC_URL ?? 'http://127.0.0.1:8545';
const USER_PK = process.env.USER_PRIVATE_KEY as Hex;
const MINT_DELEGATE = process.env.MINT_DELEGATE_ADDRESS as `0x${string}`;

if (!USER_PK || !MINT_DELEGATE) {
  console.error('Missing env');
  process.exit(1);
}

const user = privateKeyToAccount(USER_PK);
const userClient = createWalletClient({ account: user, chain: anvil, transport: http(RPC) });

function log(label: string, val: unknown) {
  const body = typeof val === 'string' ? val : JSON.stringify(val, null, 2);
  console.log(`  ${label.padEnd(28)} ${body}`);
}

async function rpc(method: string, params?: unknown, token?: string): Promise<any> {
  const res = await fetch(`${MCP_URL}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: Math.floor(Math.random() * 1e9), method, params }),
  });
  const json = (await res.json()) as any;
  return { status: res.status, body: json, www: res.headers.get('www-authenticate') };
}

async function main() {
  console.log('\n=== Phase 3a: MCP server ===\n');

  // ── [1] Resource metadata discovery ───────────────────────────────
  console.log('[1] GET /.well-known/oauth-protected-resource');
  const meta = await (await fetch(`${MCP_URL}/.well-known/oauth-protected-resource`)).json();
  log('meta', meta);

  // ── [2] Unauth: expect 401 + WWW-Authenticate ────────────────────
  console.log('\n[2] POST /mcp without auth → expect 401');
  const unauth = await rpc('initialize');
  log('status', unauth.status);
  log('www-authenticate', unauth.www);
  if (unauth.status !== 401) {
    console.error('❌ expected 401');
    process.exit(1);
  }

  // ── [3] Auth with wallet as bearer token ─────────────────────────
  const token = user.address;
  console.log(`\n[3] POST /mcp with Bearer ${token} (dev-mode JWT.sub proxy)`);

  const init = await rpc('initialize', { clientInfo: { name: 'test', version: '0' } }, token);
  log('status', init.status);
  log('protocolVersion', init.body.result?.protocolVersion);
  log('serverInfo', init.body.result?.serverInfo);
  log('instructions snippet', init.body.result?.instructions?.slice(0, 80) + '...');

  // ── [4] tools/list ────────────────────────────────────────────────
  console.log('\n[4] tools/list');
  const tools = (await rpc('tools/list', {}, token)).body.result.tools;
  for (const t of tools) log(t.name, `${t.annotations.readOnlyHint ? 'RO' : 'RW'} | ${t.description.slice(0, 60)}...`);

  // ── [5] authorization_status BEFORE activation ────────────────────
  console.log('\n[5] tools/call authorization_status (pre-activation)');
  const pre = await rpc('tools/call', { name: 'authorization_status', arguments: {} }, token);
  const preData = JSON.parse(pre.body.result.content[0].text);
  log('delegated', preData.delegated);
  log('action_required', preData.action_required);

  // ── [6] token_mint should fail (not delegated) ───────────────────
  console.log('\n[6] tools/call token_mint (should fail pre-activation)');
  const failMint = await rpc(
    'tools/call',
    { name: 'token_mint', arguments: { count: 1 } },
    token,
  );
  log('isError', failMint.body.result.isError);
  log('error body', JSON.parse(failMint.body.result.content[0].text));

  // ── [7] simulate web-side activation (user signs + relayer /activate) ─
  console.log('\n[7] Activate via web-side flow (user signs + POST /activate)');
  const auth = await userClient.signAuthorization({ contractAddress: MINT_DELEGATE, account: user });
  const actRes = await fetch(`${MCP_URL}/api/activate`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(
      { userAddress: user.address, authorization: auth },
      (_k, v) => (typeof v === 'bigint' ? v.toString() : v),
    ),
  });
  const act = await actRes.json();
  log('activate', act);

  // ── [8] authorization_status AFTER activation ────────────────────
  console.log('\n[8] tools/call authorization_status (post-activation)');
  const post = JSON.parse(
    (await rpc('tools/call', { name: 'authorization_status', arguments: {} }, token)).body.result.content[0].text,
  );
  log('delegated', post.delegated);
  log('is_ours', post.is_ours);

  // ── [8.5] Fund user EOA so fee can be paid ─────────────────────────
  console.log('\n[8.5] fund user EOA for mint fee');
  const funder = privateKeyToAccount(
    '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80' as Hex,
  );
  const funderClient = createWalletClient({ account: funder, chain: anvil, transport: http(RPC) });
  const fundTx = await funderClient.sendTransaction({ to: user.address, value: parseEther('0.01') });
  await fetch(RPC, { method: 'POST' }); // tiny yield
  log('funded tx', fundTx);

  // ── [9] token_mint should now succeed ─────────────────────────────
  console.log('\n[9] tools/call token_mint count=1 (10M $SHIT)');
  const mintRes = await rpc(
    'tools/call',
    { name: 'token_mint', arguments: { count: 1 } },
    token,
  );
  const mintData = JSON.parse(mintRes.body.result.content[0].text);
  log('tx_hash', mintData.tx_hash);
  log('minted_slots', mintData.minted_slots);
  log('balance_formatted', mintData.balance_formatted);

  // ── [10] token_balance ────────────────────────────────────────────
  console.log('\n[10] tools/call token_balance');
  const bal = JSON.parse(
    (await rpc('tools/call', { name: 'token_balance', arguments: {} }, token)).body.result.content[0].text,
  );
  log('balance_formatted', bal.balance_formatted);

  // ── [11] resources/read my-balance ────────────────────────────────
  console.log('\n[11] resources/read eip7702://my-balance');
  const resBal = await rpc('resources/read', { uri: 'eip7702://my-balance' }, token);
  log('text', resBal.body.result.contents[0].text);

  // ── [12] resources/read token ─────────────────────────────────────
  console.log('\n[12] resources/read eip7702://token');
  const resTok = await rpc('resources/read', { uri: 'eip7702://token' }, token);
  log('text', resTok.body.result.contents[0].text);

  // ── [13] token_mint schema must NOT accept userAddress ────────────
  console.log('\n[13] tools/list — token_mint schema guard (no userAddress input)');
  const mintTool = tools.find((t: any) => t.name === 'token_mint');
  if (!mintTool) {
    console.error('❌ token_mint tool missing');
    process.exit(1);
  }
  const mintProps = Object.keys(mintTool.inputSchema?.properties ?? {});
  log('input props', mintProps.join(', '));
  const forbidden = ['userAddress', 'user_address', 'to', 'recipient', 'target'];
  const leak = mintProps.find((k) => forbidden.includes(k));
  if (leak) {
    console.error(`❌ token_mint schema leaks "${leak}" — mint target must come from JWT.sub only`);
    process.exit(1);
  }
  log('result', '✓ recipient is bound to JWT.sub, not caller-supplied');

  // ── [14] token_mint over wallet cap should fail ───────────────────
  // Currently used 1 slot, 9 remaining. Request 10 → wallet_cap_reached.
  console.log('\n[14] tools/call token_mint count=10 (wallet cap guard)');
  const overCap = await rpc(
    'tools/call',
    { name: 'token_mint', arguments: { count: 10 } },
    token,
  );
  const overCapText = JSON.parse(overCap.body.result.content[0].text);
  log('isError', overCap.body.result.isError);
  log('error', overCapText);
  if (!overCap.body.result.isError) {
    console.error('❌ expected token_mint count=10 to fail (only 9 remaining)');
    process.exit(1);
  }
  const errCode = String(overCapText?.error?.code ?? overCapText?.code ?? overCapText?.error ?? '');
  if (!errCode.includes('wallet_cap')) {
    console.error(`❌ expected wallet_cap error, got: ${errCode}`);
    process.exit(1);
  }
  log('result', '✓ wallet cap enforced');

  // ── [15] token_mint without auth → 401 (not just unauth, specifically mint) ─
  console.log('\n[15] tools/call token_mint without Bearer → 401');
  const noAuthMint = await rpc(
    'tools/call',
    { name: 'token_mint', arguments: { count: 1 } },
  );
  log('status', noAuthMint.status);
  if (noAuthMint.status !== 401) {
    console.error(`❌ expected 401 for unauth mint, got ${noAuthMint.status}`);
    process.exit(1);
  }
  log('result', '✓ mint rejected without JWT');

  // ── [S1] Malformed bearer strings must not grant access ─────────
  console.log('\n[S1] garbage bearer tokens → 401');
  const garbageTokens = [
    'not-a-token',
    'Bearer',              // empty after "Bearer"
    '0xNotAnAddress',      // hex-ish but invalid address
    '0x0000',              // short hex
    'eyJhbGciOi.invalid.jwt',  // jwt-shape, bad signature
  ];
  for (const g of garbageTokens) {
    const r = await rpc('tools/list', {}, g);
    if (r.status === 200) {
      console.error(`❌ garbage bearer "${g}" was accepted`);
      process.exit(1);
    }
  }
  log('result', '✓ all garbage tokens rejected');

  // ── [S2] Bearer = random EOA address (not ours) — dev mode still requires wallet binding ─
  // In dev mode a raw address is accepted as the caller wallet. Intended for tests only.
  // Defensive assertion: caller.wallet must equal the bearer (not leak other wallets).
  console.log('\n[S2] Bearer with arbitrary address binds to THAT address, not caller');
  const randomWallet = '0x1234567890abcdef1234567890abcdef12345678';
  const randRes = await rpc('tools/call', { name: 'authorization_status', arguments: {} }, randomWallet);
  if (randRes.status === 200) {
    const body = JSON.parse(randRes.body.result.content[0].text);
    if (String(body.wallet).toLowerCase() !== randomWallet.toLowerCase()) {
      console.error(`❌ dev-mode bearer leak: passed ${randomWallet} but caller.wallet = ${body.wallet}`);
      process.exit(1);
    }
    log('result', '✓ dev-mode bearer binds to supplied address only');
  } else {
    log('result', `✓ non-dev or invalid — rejected with ${randRes.status}`);
  }

  // ── [S3] JSON-RPC batching / method whitelist ────────────────────
  console.log('\n[S3] unknown method → JSON-RPC error, not 500');
  const unknown = await rpc('admin/shutdown', {}, token);
  log('status', unknown.status);
  log('error', unknown.body?.error);
  if (unknown.body?.error?.code === undefined && unknown.status === 200) {
    console.error('❌ unknown method returned 200 without JSON-RPC error');
    process.exit(1);
  }
  log('result', '✓ unknown method handled');

  // ── [S4] resources/read with unknown URI — no data leak ──────────
  console.log('\n[S4] resources/read eip7702://admin → expect error, no leak');
  const badRes = await rpc('resources/read', { uri: 'eip7702://admin' }, token);
  log('result', badRes.body?.error ?? badRes.body?.result);
  if (badRes.body?.result?.contents?.[0]?.text?.toLowerCase().includes('relayer')) {
    console.error('❌ unknown resource URI returned relayer-related content (potential leak)');
    process.exit(1);
  }
  log('result', '✓ unknown resource does not leak data');

  console.log('\n=== ✅ Phase 3a PASS ===\n');
}

main().catch((e) => {
  console.error('❌ Phase 3a FAIL:', e);
  process.exit(1);
});
