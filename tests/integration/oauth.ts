/**
 * Phase 3a: OAuth AS end-to-end (simulated browser).
 *
 * Flow:
 *  1. POST /register                         → client_id
 *  2. GET /authorize?...                     → 302 to frontend /oauth/authorize?req=ID
 *  3. GET /oauth/session/:id                 → pull SIWE message + nonce
 *  4. (client) wallet signs SIWE message
 *  5. POST /oauth/siwe-verify                → binds wallet to session
 *  6. POST /oauth/consent                    → { redirect_to: ".../callback?code=..." }
 *  7. POST /token                            → { access_token, refresh_token }
 *  8. POST /mcp with Bearer <access_token>   → tools/list succeeds
 */

import { createWalletClient, http, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { anvil, sepolia } from 'viem/chains';
import { randomBytes, createHash } from 'node:crypto';

const BASE = process.env.BASE_URL ?? 'http://127.0.0.1:42069';
const USER_PK = process.env.USER_PRIVATE_KEY as Hex;

if (!USER_PK) {
  console.error('Missing USER_PRIVATE_KEY');
  process.exit(1);
}

const chain = process.env.CHAIN === 'sepolia' ? sepolia : anvil;
const user = privateKeyToAccount(USER_PK);
const wallet = createWalletClient({ account: user, chain, transport: http() });

function log(label: string, val: unknown) {
  const body = typeof val === 'string' ? val : JSON.stringify(val, null, 2);
  console.log(`  ${label.padEnd(28)} ${body}`);
}

function b64url(buf: Buffer) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Walk DCR → authorize → SIWE → consent for one OAuth flow.
 * Returns everything needed to exchange the fresh auth code at /token.
 * Use this to generate independent code+verifier+redirect tuples for negative tests.
 */
async function newOauthCode(): Promise<{
  clientId: string;
  code: string;
  verifier: string;
  redirectUri: string;
}> {
  const redirectUri = 'http://localhost:9999/callback';
  const reg = (await (
    await fetch(`${BASE}/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ client_name: 'oauth-test', redirect_uris: [redirectUri] }),
    })
  ).json()) as any;

  const verifier = b64url(randomBytes(32));
  const challenge = b64url(createHash('sha256').update(verifier).digest());
  const state = randomBytes(16).toString('hex');

  const authUrl = new URL(`${BASE}/authorize`);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', reg.client_id);
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('code_challenge', challenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('scope', 'mcp:tools:read');

  const ar = await fetch(authUrl.toString(), { redirect: 'manual' });
  const loc = ar.headers.get('location');
  if (!loc) throw new Error('no redirect from /authorize');
  const reqId = new URL(loc).searchParams.get('req');
  if (!reqId) throw new Error('no req id');

  const sess = (await (await fetch(`${BASE}/api/oauth/session/${reqId}`)).json()) as any;
  const siweMsg = sess.siwe.message.replace(
    '0x0000000000000000000000000000000000000000',
    user.address,
  );
  const signature = await wallet.signMessage({ message: siweMsg });

  const verify = (await (
    await fetch(`${BASE}/api/oauth/siwe-verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ session_id: reqId, message: siweMsg, signature, address: user.address }),
    })
  ).json()) as any;
  if (!verify.ok) throw new Error('SIWE verify failed: ' + JSON.stringify(verify));

  const consent = (await (
    await fetch(`${BASE}/api/oauth/consent`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ session_id: reqId }),
    })
  ).json()) as any;
  const code = consent.redirect_to ? new URL(consent.redirect_to).searchParams.get('code') : null;
  if (!code) throw new Error('no code from consent');

  return { clientId: reg.client_id, code, verifier, redirectUri };
}

async function main() {
  console.log('\n=== Phase 3a: OAuth AS end-to-end ===\n');

  // [1] DCR
  console.log('[1] DCR: POST /register');
  const regRes = await fetch(`${BASE}/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      client_name: 'test-client',
      redirect_uris: ['http://localhost:9999/callback'],
    }),
  });
  const client = (await regRes.json()) as any;
  log('client_id', client.client_id);

  // [2] /authorize — redirects to frontend /oauth/authorize?req=...
  const verifier = b64url(randomBytes(32));
  const challenge = b64url(createHash('sha256').update(verifier).digest());
  const state = randomBytes(16).toString('hex');

  const authUrl = new URL(`${BASE}/authorize`);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', client.client_id);
  authUrl.searchParams.set('redirect_uri', 'http://localhost:9999/callback');
  authUrl.searchParams.set('code_challenge', challenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('scope', 'mcp:tools:read mcp:tools:write');

  console.log('\n[2] GET /authorize');
  const authRes = await fetch(authUrl.toString(), { redirect: 'manual' });
  log('status', authRes.status);
  const loc = authRes.headers.get('location');
  log('location', loc);
  if (!loc) throw new Error('no redirect from /authorize');
  const reqId = new URL(loc).searchParams.get('req');
  if (!reqId) throw new Error('no req parameter in redirect');

  // [3] Session fetch
  console.log('\n[3] GET /oauth/session/:id');
  const sess = (await (await fetch(`${BASE}/api/oauth/session/${reqId}`)).json()) as any;
  log('client_name', sess.client_name);
  log('scope', sess.scope);
  log('siwe.nonce', sess.siwe.nonce);

  // [4] Build proper SIWE message for this user (session template uses 0x0 placeholder)
  const siweMsg = sess.siwe.message.replace(
    '0x0000000000000000000000000000000000000000',
    user.address,
  );
  const signature = await wallet.signMessage({ message: siweMsg });

  // [5] Verify SIWE
  console.log('\n[5] POST /oauth/siwe-verify');
  const verifyRes = await fetch(`${BASE}/api/oauth/siwe-verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      session_id: reqId,
      message: siweMsg,
      signature,
      address: user.address,
    }),
  });
  const verifyBody = (await verifyRes.json()) as any;
  log('status', verifyRes.status);
  log('body', verifyBody);
  if (!verifyBody.ok) throw new Error('SIWE verify failed');

  // [6] Consent → get redirect with code
  console.log('\n[6] POST /oauth/consent');
  const consentRes = await fetch(`${BASE}/api/oauth/consent`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ session_id: reqId }),
  });
  const consent = (await consentRes.json()) as any;
  log('redirect_to', consent.redirect_to);
  const code = new URL(consent.redirect_to).searchParams.get('code');
  if (!code) throw new Error('no code');

  // [7] Token exchange
  console.log('\n[7] POST /token');
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    client_id: client.client_id,
    redirect_uri: 'http://localhost:9999/callback',
    code_verifier: verifier,
  });
  const tokenRes = await fetch(`${BASE}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
  });
  const token = (await tokenRes.json()) as any;
  log('status', tokenRes.status);
  log('access_token (first 60)', token.access_token?.slice(0, 60) + '...');
  log('token_type', token.token_type);
  log('expires_in', token.expires_in);
  log('refresh_token', token.refresh_token?.slice(0, 16) + '...');
  if (!token.access_token) throw new Error('no access_token');

  // [8] Use access token against MCP
  console.log('\n[8] POST /mcp with real JWT — tools/list');
  const mcpRes = await fetch(`${BASE}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${token.access_token}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  });
  const mcp = (await mcpRes.json()) as any;
  log('status', mcpRes.status);
  log('tools', mcp.result?.tools?.map((t: any) => t.name).join(', '));
  if (mcpRes.status !== 200) throw new Error('MCP rejected real JWT');

  // [9] authorization_status via MCP with JWT (caller = wallet)
  console.log('\n[9] tools/call authorization_status');
  const authStatusRes = await fetch(`${BASE}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${token.access_token}`,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'authorization_status', arguments: {} },
    }),
  });
  const authStatus = (await authStatusRes.json()) as any;
  log('content', authStatus.result.content[0].text);

  // ─────────────────────────────────────────────────────────────
  // Security regression tests
  // ─────────────────────────────────────────────────────────────

  // [S1] authorization_code must be single-use (replay rejected)
  console.log('\n[S1] /token replay: same code consumed twice → 2nd must fail');
  const replayRes = await fetch(`${BASE}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      client_id: client.client_id,
      redirect_uri: 'http://localhost:9999/callback',
      code_verifier: verifier,
    }).toString(),
  });
  log('status', replayRes.status);
  if (replayRes.status === 200) {
    console.error('❌ CRITICAL: authorization_code accepted twice (replay allowed)');
    process.exit(1);
  }
  log('result', '✓ auth code rejected on replay');

  // [S2] PKCE: fresh flow with wrong code_verifier must fail
  console.log('\n[S2] fresh OAuth flow with WRONG code_verifier → must fail');
  const s2 = await newOauthCode();
  const wrongPkce = await fetch(`${BASE}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: s2.code,
      client_id: s2.clientId,
      redirect_uri: s2.redirectUri,
      code_verifier: b64url(randomBytes(32)), // wrong but well-formed
    }).toString(),
  });
  log('status', wrongPkce.status);
  if (wrongPkce.status === 200) {
    console.error('❌ CRITICAL: PKCE check bypassed — wrong code_verifier accepted');
    process.exit(1);
  }
  log('result', '✓ wrong PKCE verifier rejected');

  // [S3] /token with redirect_uri not matching DCR must fail
  console.log('\n[S3] fresh OAuth flow with unregistered redirect_uri → must fail');
  const s3 = await newOauthCode();
  const badRedir = await fetch(`${BASE}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: s3.code,
      client_id: s3.clientId,
      redirect_uri: 'http://evil.example/steal',
      code_verifier: s3.verifier,
    }).toString(),
  });
  log('status', badRedir.status);
  if (badRedir.status === 200) {
    console.error('❌ CRITICAL: /token accepted unregistered redirect_uri (open redirect / code leak)');
    process.exit(1);
  }
  log('result', '✓ unregistered redirect_uri rejected');

  // [S4] /token with wrong client_id must fail (client binding)
  console.log('\n[S4] fresh OAuth flow with WRONG client_id → must fail');
  const s4 = await newOauthCode();
  const wrongClient = await fetch(`${BASE}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: s4.code,
      client_id: 'c_attacker_0000000000000000',
      redirect_uri: s4.redirectUri,
      code_verifier: s4.verifier,
    }).toString(),
  });
  log('status', wrongClient.status);
  if (wrongClient.status === 200) {
    console.error('❌ CRITICAL: /token accepted wrong client_id (code not bound to original client)');
    process.exit(1);
  }
  log('result', '✓ wrong client_id rejected');

  console.log('\n=== ✅ Phase 3a OAuth PASS ===\n');
}

main().catch((e) => {
  console.error('\n❌ FAIL:', e);
  process.exit(1);
});
