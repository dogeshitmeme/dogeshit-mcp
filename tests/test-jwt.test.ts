/**
 * JWT edge-case tests — sanity-check the access token verifier against
 * the classic attack surface: expiry, wrong issuer/audience, tampered
 * signature, alg=none, wrong key. If verifyAccessToken accepts any of
 * these, MCP is wide open.
 *
 * Runs in-process — no backend needed. Exercises the same verifier MCP
 * calls, via src/oauth/jwks.ts.
 */

import { test, expect, beforeAll } from 'bun:test';
import { SignJWT, generateKeyPair } from 'jose';
import { randomBytes } from 'node:crypto';

const ISS = 'http://test-issuer.local';
const AUD = 'http://test-issuer.local/mcp';
const WALLET = '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC';

let issueAccessToken: typeof import('../src/oauth/jwks.ts').issueAccessToken;
let verifyAccessToken: typeof import('../src/oauth/jwks.ts').verifyAccessToken;
let ensureKey: typeof import('../src/oauth/jwks.ts').ensureKey;

beforeAll(async () => {
  const mod = await import('../src/oauth/jwks.ts');
  issueAccessToken = mod.issueAccessToken;
  verifyAccessToken = mod.verifyAccessToken;
  ensureKey = mod.ensureKey;
});

async function goodToken(overrides: Partial<Parameters<typeof issueAccessToken>[0]> = {}) {
  return await issueAccessToken({
    issuer: ISS,
    audience: AUD,
    subject: WALLET,
    clientId: 'c_test',
    scope: 'mcp:tools:write',
    ttlSeconds: 900,
    ...overrides,
  });
}

test('baseline: legit token verifies', async () => {
  const tok = await goodToken();
  const payload = await verifyAccessToken(tok, { issuer: ISS, audience: AUD });
  expect(payload.wallet).toBe(WALLET);
  expect(payload.sub).toBe(WALLET);
  expect(payload.iss).toBe(ISS);
  expect(payload.aud).toBe(AUD);
});

test('expired token is rejected', async () => {
  const tok = await issueAccessToken({
    issuer: ISS,
    audience: AUD,
    subject: WALLET,
    clientId: 'c_test',
    scope: 'mcp:tools:write',
    ttlSeconds: -10, // already expired
  });
  await expect(verifyAccessToken(tok, { issuer: ISS, audience: AUD })).rejects.toThrow();
});

test('wrong issuer is rejected', async () => {
  const tok = await goodToken();
  await expect(
    verifyAccessToken(tok, { issuer: 'http://evil.local', audience: AUD }),
  ).rejects.toThrow();
});

test('wrong audience is rejected', async () => {
  const tok = await goodToken();
  await expect(
    verifyAccessToken(tok, { issuer: ISS, audience: 'http://evil.local/mcp' }),
  ).rejects.toThrow();
});

test('tampered signature is rejected', async () => {
  const tok = await goodToken();
  const parts = tok.split('.');
  expect(parts.length).toBe(3);
  // Replace signature with all-zeros (invalid ECDSA sig: r = s = 0).
  // Flipping a single char at the tail is not always a strong enough
  // perturbation — pick a structurally invalid signature instead.
  parts[2] = 'A'.repeat(parts[2]!.length);
  const tampered = parts.join('.');
  await expect(
    verifyAccessToken(tampered, { issuer: ISS, audience: AUD }),
  ).rejects.toThrow();
});

test('tampered payload (changes wallet claim) is rejected', async () => {
  const tok = await goodToken();
  const [h, p, s] = tok.split('.');
  const payload = JSON.parse(Buffer.from(p!, 'base64url').toString('utf-8'));
  payload.wallet = '0x0000000000000000000000000000000000000001';
  payload.sub = '0x0000000000000000000000000000000000000001';
  const newP = Buffer.from(JSON.stringify(payload)).toString('base64url').replace(/=+$/, '');
  const tampered = [h, newP, s].join('.');
  await expect(
    verifyAccessToken(tampered, { issuer: ISS, audience: AUD }),
  ).rejects.toThrow();
});

test('alg=none is rejected', async () => {
  const k = await ensureKey();
  const tok = await goodToken();
  const [, p] = tok.split('.');
  const noneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'at+jwt', kid: k.kid }))
    .toString('base64url')
    .replace(/=+$/, '');
  const forged = `${noneHeader}.${p}.`;
  await expect(
    verifyAccessToken(forged, { issuer: ISS, audience: AUD }),
  ).rejects.toThrow();
});

test('alg-confusion (HS256 with public key as secret) is rejected', async () => {
  // Attacker exports the JWKS public key (publicly available via /jwks.json)
  // and signs a JWT with HS256 using that key as the HMAC secret. If the
  // verifier accepts HS256 signed with the EC public key, anyone can forge
  // any token. The jose verifier MUST be pinned to ES256 only.
  const k = await ensureKey();
  const pubJwk = k.jwk;
  // Use the public key material as raw HMAC secret. Reproduce the classic
  // HS256/RS256 confusion exploit using the key's public x/y coordinates.
  const hmacKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(JSON.stringify(pubJwk)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const forged = await new SignJWT({ wallet: WALLET, client_id: 'c_test', scope: 'mcp:tools:write' })
    .setProtectedHeader({ alg: 'HS256', kid: k.kid, typ: 'at+jwt' })
    .setIssuer(ISS)
    .setAudience(AUD)
    .setSubject(WALLET)
    .setIssuedAt()
    .setExpirationTime(Math.floor(Date.now() / 1000) + 900)
    .setJti(randomBytes(8).toString('hex'))
    .sign(hmacKey as unknown as CryptoKey);
  await expect(
    verifyAccessToken(forged, { issuer: ISS, audience: AUD }),
  ).rejects.toThrow();
});

test('token signed with a different ES256 key is rejected', async () => {
  // Generate a completely separate keypair, sign a token that mimics the
  // shape of ours. Without key-id collision + matching private key, the
  // signature must not validate.
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  const ours = await ensureKey();
  const forged = await new SignJWT({
    wallet: WALLET,
    client_id: 'c_test',
    scope: 'mcp:tools:write',
  })
    .setProtectedHeader({ alg: 'ES256', kid: ours.kid, typ: 'at+jwt' })
    .setIssuer(ISS)
    .setAudience(AUD)
    .setSubject(WALLET)
    .setIssuedAt()
    .setExpirationTime(Math.floor(Date.now() / 1000) + 900)
    .setJti('evil')
    .sign(privateKey);
  await expect(
    verifyAccessToken(forged, { issuer: ISS, audience: AUD }),
  ).rejects.toThrow();
});

test('wrong typ header is rejected (must be at+jwt)', async () => {
  const k = await ensureKey();
  const forged = await new SignJWT({ wallet: WALLET, client_id: 'c_test', scope: 'mcp:tools:write' })
    .setProtectedHeader({ alg: 'ES256', kid: k.kid, typ: 'jwt' }) // wrong typ
    .setIssuer(ISS)
    .setAudience(AUD)
    .setSubject(WALLET)
    .setIssuedAt()
    .setExpirationTime(Math.floor(Date.now() / 1000) + 900)
    .setJti(randomBytes(8).toString('hex'))
    .sign(k.privateKey);
  await expect(
    verifyAccessToken(forged, { issuer: ISS, audience: AUD }),
  ).rejects.toThrow();
});

test('malformed JWT (not 3 parts) is rejected', async () => {
  await expect(
    verifyAccessToken('not.a.valid.jwt.token', { issuer: ISS, audience: AUD }),
  ).rejects.toThrow();
  await expect(verifyAccessToken('garbage', { issuer: ISS, audience: AUD })).rejects.toThrow();
  await expect(verifyAccessToken('', { issuer: ISS, audience: AUD })).rejects.toThrow();
});
