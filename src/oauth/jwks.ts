import { generateKeyPair, exportJWK, importJWK, SignJWT, jwtVerify, type JWK } from 'jose';
import { randomBytes } from 'node:crypto';
import { keyStore } from './store.ts';

const ALG = 'ES256';

/**
 * Single active kid, persisted to sqlite (oauth_signing_keys). Restarts
 * preserve kid + private JWK so outstanding access tokens stay valid.
 * Schema leaves room for future 2-kid rotation with grace window.
 */
type KeyPair = {
  kid: string;
  privateKey: CryptoKey;
  jwk: JWK; // public JWK exposed at /jwks.json
};

let current: KeyPair | null = null;

function publicFromPrivate(privateJwk: JWK, kid: string): JWK {
  // ES256 private JWK has `d`; stripping it leaves the public key.
  const { d: _d, ...pub } = privateJwk;
  return { ...pub, kid, alg: ALG, use: 'sig' };
}

export async function ensureKey(): Promise<KeyPair> {
  if (current) return current;

  const existing = keyStore.getLatest();
  if (existing) {
    const privateJwk = existing.jwkPrivate as JWK;
    const privateKey = (await importJWK(privateJwk, ALG)) as CryptoKey;
    const jwk = publicFromPrivate(privateJwk, existing.kid);
    current = { kid: existing.kid, privateKey, jwk };
    return current;
  }

  const { privateKey } = await generateKeyPair(ALG, { extractable: true });
  const privateJwk = await exportJWK(privateKey);
  const kid = randomBytes(8).toString('hex');
  keyStore.insert({ kid, alg: ALG, jwkPrivate: privateJwk as Record<string, unknown> });
  const jwk = publicFromPrivate(privateJwk, kid);
  current = { kid, privateKey, jwk };
  return current;
}

/** Test-only: clear the in-memory cache so the next ensureKey() reloads from sqlite. */
export function _resetCache(): void {
  current = null;
}

export async function jwks(): Promise<{ keys: JWK[] }> {
  const k = await ensureKey();
  return { keys: [k.jwk] };
}

export type IssueParams = {
  issuer: string;
  audience: string;
  subject: string; // wallet address
  clientId: string;
  scope: string;
  ttlSeconds: number;
};

export async function issueAccessToken(p: IssueParams): Promise<string> {
  const k = await ensureKey();
  return new SignJWT({
    wallet: p.subject,
    client_id: p.clientId,
    scope: p.scope,
  })
    .setProtectedHeader({ alg: ALG, kid: k.kid, typ: 'at+jwt' })
    .setIssuer(p.issuer)
    .setAudience(p.audience)
    .setSubject(p.subject)
    .setIssuedAt()
    .setExpirationTime(Math.floor(Date.now() / 1000) + p.ttlSeconds)
    .setJti(randomBytes(16).toString('hex'))
    .sign(k.privateKey);
}

export type VerifiedToken = {
  wallet: string;
  client_id?: string;
  scope?: string;
  sub: string;
  iss: string;
  aud: string;
  exp: number;
};

export async function verifyAccessToken(
  token: string,
  expected: { issuer: string; audience: string },
): Promise<VerifiedToken> {
  const k = await ensureKey();
  const key = await importJWK(k.jwk, ALG);
  const { payload, protectedHeader } = await jwtVerify(token, key, {
    issuer: expected.issuer,
    audience: expected.audience,
    typ: 'at+jwt',
  });
  if (protectedHeader.kid !== k.kid) {
    // (MVP single kid — tolerate missing kid)
  }
  return payload as unknown as VerifiedToken;
}
