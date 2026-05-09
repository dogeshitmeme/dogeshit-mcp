import { Hono } from 'hono';
import { isAddress, type Address } from 'viem';
import {
  clientStore,
  sessionStore,
  codeStore,
  refreshStore,
} from './store.ts';
import { jwks, issueAccessToken } from './jwks.ts';
import { buildSiweMessage, verifySiwe } from './siwe.ts';
import { rateLimit, byIp, byIpUnlessTrusted } from '../rate-limit.ts';

// Per-IP limits for OAuth endpoints. /register is tightest — unbounded DCR
// would fill clientStore (in-mem MVP). /authorize + /token are browser flows
// driven by a real user, so 30/min is plenty. siwe-verify does ECDSA recovery
// on every call, so we cap it to deter bulk probing.
const REGISTER_LIMIT = { capacity: 5, windowMs: 60_000 };
const AUTH_LIMIT = { capacity: 30, windowMs: 60_000 };
const TOKEN_LIMIT = { capacity: 30, windowMs: 60_000 };
const SESSION_READ_LIMIT = { capacity: 60, windowMs: 60_000 };
const SIWE_LIMIT = { capacity: 10, windowMs: 60_000 };
const CONSENT_LIMIT = { capacity: 10, windowMs: 60_000 };

const ACCESS_TTL = 15 * 60; // 15 min

export function oauthApp(config: {
  baseUrl: string;         // e.g. http://127.0.0.1:42069
  frontendUrl: string;     // e.g. http://127.0.0.1:3030
  mcpResource: string;     // e.g. http://127.0.0.1:42069/mcp
  siweDomain: string;      // e.g. 127.0.0.1:42069
  chainId: number;
}) {
  const app = new Hono();

  // ── RFC 8414 AS metadata ────────────────────────────────────────
  app.get('/.well-known/oauth-authorization-server', (c) =>
    c.json({
      issuer: config.baseUrl,
      authorization_endpoint: `${config.baseUrl}/authorize`,
      token_endpoint: `${config.baseUrl}/token`,
      registration_endpoint: `${config.baseUrl}/register`,
      jwks_uri: `${config.baseUrl}/jwks.json`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
      scopes_supported: ['mcp:tools:read', 'mcp:tools:write', 'offline_access'],
    }),
  );

  // ── JWKS ────────────────────────────────────────────────────────
  app.get('/jwks.json', async (c) => c.json(await jwks()));

  // ── DCR: POST /register ─────────────────────────────────────────
  app.post('/register', rateLimit('oauth-register', REGISTER_LIMIT, byIpUnlessTrusted), async (c) => {
    let body: any;
    try {
      body = await c.req.json();
    } catch {
      return c.json({ error: 'invalid_client_metadata' }, 400);
    }
    const redirect_uris = body.redirect_uris;
    if (!Array.isArray(redirect_uris) || redirect_uris.length === 0) {
      return c.json({ error: 'invalid_redirect_uri' }, 400);
    }
    const client = clientStore.register({
      client_name: body.client_name,
      redirect_uris,
    });
    return c.json(
      {
        client_id: client.client_id,
        client_id_issued_at: Math.floor(client.created_at / 1000),
        redirect_uris: client.redirect_uris,
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
      },
      201,
    );
  });

  // ── GET /authorize ──────────────────────────────────────────────
  // Validates params, creates a session, redirects browser to frontend consent UI
  app.get('/authorize', rateLimit('oauth-authorize', AUTH_LIMIT, byIp), (c) => {
    const client_id = c.req.query('client_id');
    const redirect_uri = c.req.query('redirect_uri');
    const response_type = c.req.query('response_type');
    const code_challenge = c.req.query('code_challenge');
    const code_challenge_method = c.req.query('code_challenge_method');
    const state = c.req.query('state');
    const scope = c.req.query('scope') ?? 'mcp:tools:read mcp:tools:write';
    const resource = c.req.query('resource');

    const client = client_id ? clientStore.get(client_id) : undefined;
    if (!client) return c.text('invalid_client', 400);
    if (!redirect_uri || !client.redirect_uris.includes(redirect_uri)) {
      return c.text('invalid_redirect_uri', 400);
    }
    if (response_type !== 'code') return redirectErr(redirect_uri, state, 'unsupported_response_type');
    if (!code_challenge) return redirectErr(redirect_uri, state, 'invalid_request', 'code_challenge required');
    if (code_challenge_method && code_challenge_method !== 'S256') {
      return redirectErr(redirect_uri, state, 'invalid_request', 'only S256 supported');
    }

    const session = sessionStore.create({
      client_id: client_id!,
      redirect_uri,
      code_challenge,
      state,
      scope,
      resource,
    });

    const url = new URL(`${config.frontendUrl}/oauth/authorize`);
    url.searchParams.set('req', session.id);
    return c.redirect(url.toString(), 302);
  });

  // ── Browser ↔ AS internal API (consumed by /oauth/authorize page) ────

  // GET /oauth/session/:id — fetch session for rendering
  app.get('/api/oauth/session/:id', rateLimit('oauth-session', SESSION_READ_LIMIT, byIp), (c) => {
    const s = sessionStore.get(c.req.param('id'));
    if (!s) return c.json({ error: 'session_not_found' }, 404);
    const client = clientStore.get(s.client_id);
    return c.json({
      id: s.id,
      client_id: s.client_id,
      client_name: client?.client_name,
      redirect_uri: s.redirect_uri,
      scope: s.scope,
      resource: s.resource,
      wallet: s.wallet ?? null,
      siwe: {
        message: buildSiweMessage({
          domain: config.siweDomain,
          address: (s.wallet ?? '0x0000000000000000000000000000000000000000') as Address,
          // Per EIP-4361 the URI is "the URL from which the signing
          // request originated" — for MCP/OAuth flows that's the resource
          // claude.ai requested in the /authorize call (RFC 8707), e.g.
          // https://sepolia.dogeshit.meme/mcp. That's what the user is
          // actually authorizing claude.ai to access. Fall back to the
          // consent UI page only if no resource was supplied.
          uri: s.resource ?? `${config.frontendUrl}/oauth/authorize`,
          chainId: config.chainId,
          nonce: s.siwe_nonce,
        }),
        nonce: s.siwe_nonce,
      },
    });
  });

  // POST /oauth/siwe-verify — verify signature, bind wallet to session
  app.post('/api/oauth/siwe-verify', rateLimit('oauth-siwe', SIWE_LIMIT, byIp), async (c) => {
    const body = await c.req.json();
    const { session_id, message, signature, address } = body;
    const s = sessionStore.get(session_id);
    if (!s) return c.json({ error: 'session_not_found' }, 404);
    if (!isAddress(address)) return c.json({ error: 'invalid_address' }, 400);

    const ok = await verifySiwe({
      message,
      signature,
      expected: {
        address: address as Address,
        nonce: s.siwe_nonce,
        domain: config.siweDomain,
        chainId: config.chainId,
      },
    });
    if (!ok) return c.json({ error: 'siwe_verify_failed' }, 401);
    sessionStore.setWallet(s.id, address as Address);
    return c.json({ ok: true, wallet: address });
  });

  // POST /oauth/consent — finalize, return redirect URL with code
  app.post('/api/oauth/consent', rateLimit('oauth-consent', CONSENT_LIMIT, byIp), async (c) => {
    const body = await c.req.json();
    const { session_id } = body;
    const s = sessionStore.get(session_id);
    if (!s) return c.json({ error: 'session_not_found' }, 404);
    if (!s.wallet) return c.json({ error: 'siwe_not_completed' }, 400);

    const authCode = codeStore.issue({
      client_id: s.client_id,
      redirect_uri: s.redirect_uri,
      code_challenge: s.code_challenge,
      scope: s.scope,
      resource: s.resource,
      wallet: s.wallet,
    });
    sessionStore.delete(s.id);

    const redir = new URL(s.redirect_uri);
    redir.searchParams.set('code', authCode.code);
    if (s.state) redir.searchParams.set('state', s.state);

    return c.json({ redirect_to: redir.toString() });
  });

  // ── POST /token ─────────────────────────────────────────────────
  app.post('/token', rateLimit('oauth-token', TOKEN_LIMIT, byIpUnlessTrusted), async (c) => {
    const ct = c.req.header('content-type') ?? '';
    let body: Record<string, string>;
    if (ct.includes('application/x-www-form-urlencoded')) {
      const form = await c.req.formData();
      body = Object.fromEntries(Array.from(form.entries()).map(([k, v]) => [k, String(v)]));
    } else {
      body = (await c.req.json()) as Record<string, string>;
    }

    const grant = body.grant_type;
    if (grant === 'authorization_code') {
      const code = body.code;
      const client_id = body.client_id;
      const redirect_uri = body.redirect_uri;
      const code_verifier = body.code_verifier;

      if (!code || !client_id || !redirect_uri || !code_verifier) {
        return c.json({ error: 'invalid_request' }, 400);
      }
      const authCode = codeStore.consume(code);
      if (!authCode) return c.json({ error: 'invalid_grant', error_description: 'code expired or invalid' }, 400);
      if (authCode.client_id !== client_id || authCode.redirect_uri !== redirect_uri) {
        return c.json({ error: 'invalid_grant', error_description: 'code binding mismatch' }, 400);
      }

      // PKCE: SHA256(verifier) base64url == code_challenge
      const computed = await s256(code_verifier);
      if (computed !== authCode.code_challenge) {
        return c.json({ error: 'invalid_grant', error_description: 'PKCE verifier mismatch' }, 400);
      }

      const access_token = await issueAccessToken({
        issuer: config.baseUrl,
        audience: config.mcpResource,
        subject: authCode.wallet,
        clientId: authCode.client_id,
        scope: authCode.scope,
        ttlSeconds: ACCESS_TTL,
      });

      const refresh = refreshStore.issue({
        client_id: authCode.client_id,
        wallet: authCode.wallet,
        scope: authCode.scope,
        resource: authCode.resource,
      });

      return c.json({
        access_token,
        token_type: 'Bearer',
        expires_in: ACCESS_TTL,
        refresh_token: refresh.token,
        scope: authCode.scope,
      });
    }

    if (grant === 'refresh_token') {
      const r = refreshStore.consume(body.refresh_token ?? '');
      if (!r) return c.json({ error: 'invalid_grant' }, 400);
      const access_token = await issueAccessToken({
        issuer: config.baseUrl,
        audience: config.mcpResource,
        subject: r.wallet,
        clientId: r.client_id,
        scope: r.scope,
        ttlSeconds: ACCESS_TTL,
      });
      const newRefresh = refreshStore.issue({
        client_id: r.client_id,
        wallet: r.wallet,
        scope: r.scope,
        resource: r.resource,
      });
      return c.json({
        access_token,
        token_type: 'Bearer',
        expires_in: ACCESS_TTL,
        refresh_token: newRefresh.token,
        scope: r.scope,
      });
    }

    return c.json({ error: 'unsupported_grant_type' }, 400);
  });

  return app;
}

async function s256(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const hash = await crypto.subtle.digest('SHA-256', data);
  // base64url
  const b = Buffer.from(new Uint8Array(hash))
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  return b;
}

function redirectErr(redirect_uri: string, state: string | undefined, error: string, desc?: string) {
  const u = new URL(redirect_uri);
  u.searchParams.set('error', error);
  if (desc) u.searchParams.set('error_description', desc);
  if (state) u.searchParams.set('state', state);
  return Response.redirect(u.toString(), 302);
}
