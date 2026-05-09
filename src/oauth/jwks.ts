import { generateKeyPair, exportJWK, importJWK, SignJWT, jwtVerify, type JWK } from 'jose';
import { randomBytes } from 'node:crypto';

const ALG = 'ES256';

/** MVP: one active kid. Prod would do 2-kid rotation with grace window. */
type KeyPair = {
  kid: string;
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  jwk: JWK;
};

let current: KeyPair | null = null;

export async function ensureKey(): Promise<KeyPair> {
  if (current) return current;
  const { publicKey, privateKey } = await generateKeyPair(ALG, { extractable: true });
  const jwk = await exportJWK(publicKey);
  const kid = randomBytes(8).toString('hex');
  jwk.kid = kid;
  jwk.alg = ALG;
  jwk.use = 'sig';
  current = { kid, publicKey, privateKey, jwk };
  return current;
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
