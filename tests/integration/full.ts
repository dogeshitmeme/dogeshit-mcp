/**
 * Full end-to-end local test — OAuth → 7702 → real mint.
 *
 * Runs without a browser by driving all flows via viem. This is the single
 * best-proof-of-correctness script. If this passes, the whole stack works.
 *
 * Prereq:
 *   1. anvil --hardfork prague
 *   2. forge script Deploy.s.sol --broadcast
 *   3. bun run src/server.ts  (separate terminal)
 *   4. bun run tests/integration/full.ts
 */

import {
  createWalletClient,
  createPublicClient,
  http,
  parseEther,
  formatEther,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { anvil, sepolia } from 'viem/chains';
import { randomBytes, createHash } from 'node:crypto';

const BASE = process.env.BASE_URL ?? 'http://127.0.0.1:42069';
const RPC = process.env.RPC_URL ?? 'http://127.0.0.1:8545';
const USER_PK = process.env.USER_PRIVATE_KEY as Hex;
const MINT_DELEGATE = process.env.MINT_DELEGATE_ADDRESS as `0x${string}`;

if (!USER_PK || !MINT_DELEGATE) {
  console.error('Missing env: USER_PRIVATE_KEY / MINT_DELEGATE_ADDRESS');
  process.exit(1);
}

// Pick chain from env CHAIN (set by .env). Tests can run against anvil or sepolia
// without source edits.
const chain = process.env.CHAIN === 'sepolia' ? sepolia : anvil;

const user = privateKeyToAccount(USER_PK);
const wallet = createWalletClient({ account: user, chain, transport: http(RPC) });
const pub = createPublicClient({ chain, transport: http(RPC) });

function log(label: string, val: unknown) {
  const s = typeof val === 'string' ? val : JSON.stringify(val, null, 2);
  console.log(`  ${label.padEnd(30)} ${s}`);
}

function b64url(buf: Buffer) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function section(n: number, title: string) {
  console.log(`\n─── [${n}] ${title} ───`);
}

async function main() {
  console.log('\n════════ Full stack E2E ════════');
  log('Wallet', user.address);
  log('Backend', BASE);

  // ─────────────────────────────────────────────────
  section(1, 'OAuth AS: DCR + authorize + SIWE + token');
  const dcr = await (
    await fetch(`${BASE}/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ client_name: 'e2e-test', redirect_uris: ['http://localhost:9999/cb'] }),
    })
  ).json() as any;
  log('client_id', dcr.client_id);

  const verifier = b64url(randomBytes(32));
  const challenge = b64url(createHash('sha256').update(verifier).digest());
  const state = randomBytes(16).toString('hex');

  const authUrl = new URL(`${BASE}/authorize`);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', dcr.client_id);
  authUrl.searchParams.set('redirect_uri', 'http://localhost:9999/cb');
  authUrl.searchParams.set('code_challenge', challenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('scope', 'mcp:tools:read mcp:tools:write');

  const authRes = await fetch(authUrl.toString(), { redirect: 'manual' });
  const reqId = new URL(authRes.headers.get('location')!).searchParams.get('req')!;
  const session = (await (await fetch(`${BASE}/api/oauth/session/${reqId}`)).json()) as any;

  const siweMsg = session.siwe.message.replace(
    '0x0000000000000000000000000000000000000000',
    user.address,
  );
  const signature = await wallet.signMessage({ message: siweMsg });
  await fetch(`${BASE}/api/oauth/siwe-verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ session_id: reqId, message: siweMsg, signature, address: user.address }),
  });

  const consent = (await (await fetch(`${BASE}/api/oauth/consent`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ session_id: reqId }),
  })).json()) as any;
  const code = new URL(consent.redirect_to).searchParams.get('code')!;

  const tokenRes = (await (await fetch(`${BASE}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      client_id: dcr.client_id,
      redirect_uri: 'http://localhost:9999/cb',
      code_verifier: verifier,
    }).toString(),
  })).json()) as any;
  const accessToken = tokenRes.access_token as string;
  log('access_token', accessToken.slice(0, 60) + '…');

  // ─────────────────────────────────────────────────
  section(2, 'MCP pre-check: authorization_status (should be not delegated)');
  async function mcp(method: string, params?: unknown) {
    const r = await fetch(`${BASE}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${accessToken}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: Math.random(), method, params }),
    });
    return (await r.json()) as any;
  }
  const pre = await mcp('tools/call', { name: 'authorization_status', arguments: {} });
  const preData = JSON.parse(pre.result.content[0].text);
  log('delegated', preData.delegated);
  log('action_required', preData.action_required);

  // ─────────────────────────────────────────────────
  // Fund FIRST so the user can broadcast their own type-4 activation tx.
  // Self-submit model: user pays activation gas (~30k) + mint fee (0.00111 × N).
  // Use RELAYER_PRIVATE_KEY as funder — it's the only persistently-funded wallet
  // available on every network (mainnet/sepolia have ~1 ETH; anvil acct 1 has
  // pre-loaded test ETH). The pre-d2c0e9d code referenced DEPLOYER_PRIVATE_KEY
  // which no longer exists post the D1/D2 split refactor.
  section(3, 'Fund user EOA with ETH (covers self-activation gas + mint fee)');
  const funderPk = (process.env.RELAYER_PRIVATE_KEY ??
    '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80') as Hex;
  const funder = privateKeyToAccount(funderPk);
  const funderClient = createWalletClient({ account: funder, chain, transport: http(RPC) });
  const userBalBefore = await pub.getBalance({ address: user.address });
  if (userBalBefore < parseEther('0.005')) {
    const fundTx = await funderClient.sendTransaction({ to: user.address, value: parseEther('0.01') });
    await pub.waitForTransactionReceipt({ hash: fundTx });
  } else {
    log('skip funding — user already has', formatEther(userBalBefore));
  }
  log('user ETH balance', formatEther(await pub.getBalance({ address: user.address })));

  // ─────────────────────────────────────────────────
  section(3.5, 'User self-submits type-4 activation tx (no relayer involvement)');
  // viem signAuthorization with the same account that broadcasts → executor:'self'
  // → nonce = current + 1 (the broadcasting tx itself increments authority's
  // nonce by 1 before the auth applies). No drift possible.
  const selfAuth = await wallet.signAuthorization({
    contractAddress: MINT_DELEGATE,
    account: user,
    executor: 'self',
  });
  // sync() is the MintDelegate no-op — gives the EVM a target to apply the
  // delegation against without spending any Token.mint slot.
  const SYNC_SELECTOR = '0xfff6cae9';
  const activateTx = await wallet.sendTransaction({
    to: user.address,
    data: SYNC_SELECTOR as `0x${string}`,
    authorizationList: [selfAuth],
  });
  await pub.waitForTransactionReceipt({ hash: activateTx });
  const codeAfterActivate = await pub.getCode({ address: user.address });
  log('activate tx', activateTx);
  log('eoa code', codeAfterActivate);
  const expectedDesignator = `0xef0100${MINT_DELEGATE.slice(2).toLowerCase()}`;
  if ((codeAfterActivate ?? '0x').toLowerCase() !== expectedDesignator) {
    console.error(`\n❌ self-activation didn't apply: code=${codeAfterActivate}, expected=${expectedDesignator}`);
    process.exit(1);
  }

  // ─────────────────────────────────────────────────
  section(4, 'MCP post-activation: token_mint (default count=1, 10M $SHIT)');
  const mintRes = await mcp('tools/call', {
    name: 'token_mint',
    arguments: { count: 1 },
  });
  log('raw mintRes', JSON.stringify(mintRes, null, 2));
  const mintData = JSON.parse(mintRes.result.content[0].text);
  log('tx_hash', mintData.tx_hash);
  log('minted_slots', mintData.minted_slots);
  log('balance_formatted', mintData.balance_formatted);
  if (mintData.error) {
    console.error(`\n❌ token_mint returned error: ${JSON.stringify(mintData.error)}`);
    process.exit(1);
  }

  // ─────────────────────────────────────────────────
  section(5, 'Read resources/read eip7702://my-balance');
  const resBal = await mcp('resources/read', { uri: 'eip7702://my-balance' });
  log('my-balance', resBal.result.contents[0].text);

  // ─────────────────────────────────────────────────
  section(6, 'Attack: user self-sends tx to Token.mint — should revert');
  try {
    const tx = await wallet.sendTransaction({
      to: process.env.TOKEN_ADDRESS! as `0x${string}`,
      data: '0xa0712d6800000000000000000000000000000000000000000000000000000000000003e8' as Hex, // mint(1000)
    });
    const r = await pub.waitForTransactionReceipt({ hash: tx });
    log('status', r.status);
    if (r.status !== 'reverted') {
      console.error('  ❌ attack succeeded — tx.origin gate is broken');
      process.exit(1);
    }
    console.log('  ✓ self-mint reverted (tx.origin gate holds)');
  } catch (e: any) {
    console.log(`  ✓ self-mint rejected: ${e.shortMessage ?? e.message?.slice(0, 80)}`);
  }

  // ─────────────────────────────────────────────────
  section(7, 'Final balance — direct chain read (no /api/status, that route is gone)');
  const cfg = (await (await fetch(`${BASE}/api/config`)).json()) as { token: `0x${string}` };
  const tokenAbi = [
    { name: 'balanceOf', type: 'function', stateMutability: 'view',
      inputs: [{ type: 'address' }], outputs: [{ type: 'uint256' }] },
  ] as const;
  const [eoaCode, balance] = await Promise.all([
    pub.getCode({ address: user.address }),
    pub.readContract({
      address: cfg.token, abi: tokenAbi, functionName: 'balanceOf', args: [user.address],
    }) as Promise<bigint>,
  ]);
  const isOurs = !!eoaCode && eoaCode.toLowerCase().startsWith('0xef0100')
    && eoaCode.length === 2 + 46
    && `0x${eoaCode.slice(8)}`.toLowerCase() === MINT_DELEGATE.toLowerCase();
  log('delegated', isOurs);
  log('balance', formatEther(balance));

  const expected = parseEther('10000000'); // 1 slot × 10M
  if (balance !== expected) {
    console.error(`\n❌ expected ${formatEther(expected)} $SHIT, got ${formatEther(balance)}`);
    process.exit(1);
  }

  console.log('\n════════ ✅ Full E2E PASS ════════\n');
}

main().catch((e) => {
  console.error('\n❌ FAIL:', e);
  process.exit(1);
});
