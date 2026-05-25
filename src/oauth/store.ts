import { Database } from 'bun:sqlite';
import { randomBytes } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import type { Address } from 'viem';

/**
 * Persistent OAuth store — bun:sqlite.
 *
 * Survives backend restarts so already-authorized claude.ai clients don't
 * need to re-run the full OAuth+SIWE+7702 flow every time we deploy.
 *
 * Tables:
 *   oauth_clients         DCR registrations (no expiry)
 *   oauth_sessions        in-flight /authorize sessions (10 min TTL)
 *   oauth_auth_codes      one-shot authorization codes (1 min TTL)
 *   oauth_refresh_tokens  rotating refresh tokens (7 day TTL)
 *
 * Bulk expiry pruning runs on a 60s timer; individual touches additionally
 * check expire_at and return undefined if past, so an expired code can't be
 * replayed by a race with the pruner. Consume semantics match the prior
 * in-mem impl: DELETE always fires for single-use rows.
 */

const DB_PATH = process.env.OAUTH_DB_PATH ?? '.data/oauth.sqlite';

mkdirSync(dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH);

db.run(`
  CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id     TEXT PRIMARY KEY,
    client_name   TEXT,
    redirect_uris TEXT NOT NULL,
    created_at    INTEGER NOT NULL
  )
`);

db.run(`
  CREATE TABLE IF NOT EXISTS oauth_sessions (
    id             TEXT PRIMARY KEY,
    client_id      TEXT NOT NULL,
    redirect_uri   TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    state          TEXT,
    scope          TEXT NOT NULL,
    resource       TEXT,
    siwe_nonce     TEXT NOT NULL,
    wallet         TEXT,
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL
  )
`);
db.run(`CREATE INDEX IF NOT EXISTS idx_sessions_expires ON oauth_sessions(expires_at)`);

db.run(`
  CREATE TABLE IF NOT EXISTS oauth_auth_codes (
    code           TEXT PRIMARY KEY,
    client_id      TEXT NOT NULL,
    redirect_uri   TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    scope          TEXT NOT NULL,
    resource       TEXT,
    wallet         TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL
  )
`);
db.run(`CREATE INDEX IF NOT EXISTS idx_codes_expires ON oauth_auth_codes(expires_at)`);

db.run(`
  CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
    token      TEXT PRIMARY KEY,
    client_id  TEXT NOT NULL,
    wallet     TEXT NOT NULL,
    scope      TEXT NOT NULL,
    resource   TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  )
`);
db.run(`CREATE INDEX IF NOT EXISTS idx_refresh_expires ON oauth_refresh_tokens(expires_at)`);

// JWKS signing key, persisted so kid + private JWK survive restarts.
// Without this, every restart regenerates the kid and invalidates all
// outstanding access tokens (clients must refresh). Single active kid;
// schema leaves room for future 2-kid rotation if needed.
db.run(`
  CREATE TABLE IF NOT EXISTS oauth_signing_keys (
    kid          TEXT PRIMARY KEY,
    alg          TEXT NOT NULL,
    jwk_private  TEXT NOT NULL,
    created_at   INTEGER NOT NULL
  )
`);

// ─── prepared statements ─────────────────────────────────────────

const stmts = {
  clientInsert: db.prepare<unknown, [string, string | null, string, number]>(
    `INSERT INTO oauth_clients (client_id, client_name, redirect_uris, created_at) VALUES (?, ?, ?, ?)`,
  ),
  clientGet: db.prepare<ClientRow, [string]>(`SELECT * FROM oauth_clients WHERE client_id = ?`),

  sessionInsert: db.prepare<
    unknown,
    [
      string, // id
      string, // client_id
      string, // redirect_uri
      string, // code_challenge
      string | null, // state
      string, // scope
      string | null, // resource
      string, // siwe_nonce
      number, // created_at
      number, // expires_at
    ]
  >(
    `INSERT INTO oauth_sessions (id, client_id, redirect_uri, code_challenge, state, scope, resource, siwe_nonce, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ),
  sessionGet: db.prepare<SessionRow, [string]>(`SELECT * FROM oauth_sessions WHERE id = ?`),
  sessionSetWallet: db.prepare<unknown, [string, string]>(
    `UPDATE oauth_sessions SET wallet = ? WHERE id = ?`,
  ),
  sessionDelete: db.prepare<unknown, [string]>(`DELETE FROM oauth_sessions WHERE id = ?`),
  sessionPrune: db.prepare<unknown, [number]>(`DELETE FROM oauth_sessions WHERE expires_at < ?`),

  codeInsert: db.prepare<
    unknown,
    [string, string, string, string, string, string | null, string, number, number]
  >(
    `INSERT INTO oauth_auth_codes (code, client_id, redirect_uri, code_challenge, scope, resource, wallet, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ),
  codeGet: db.prepare<CodeRow, [string]>(`SELECT * FROM oauth_auth_codes WHERE code = ?`),
  codeDelete: db.prepare<unknown, [string]>(`DELETE FROM oauth_auth_codes WHERE code = ?`),
  codePrune: db.prepare<unknown, [number]>(`DELETE FROM oauth_auth_codes WHERE expires_at < ?`),

  refreshInsert: db.prepare<
    unknown,
    [string, string, string, string, string | null, number, number]
  >(
    `INSERT INTO oauth_refresh_tokens (token, client_id, wallet, scope, resource, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ),
  refreshGet: db.prepare<RefreshRow, [string]>(`SELECT * FROM oauth_refresh_tokens WHERE token = ?`),
  refreshDelete: db.prepare<unknown, [string]>(`DELETE FROM oauth_refresh_tokens WHERE token = ?`),
  refreshPrune: db.prepare<unknown, [number]>(
    `DELETE FROM oauth_refresh_tokens WHERE expires_at < ?`,
  ),

  keyInsert: db.prepare<unknown, [string, string, string, number]>(
    `INSERT INTO oauth_signing_keys (kid, alg, jwk_private, created_at) VALUES (?, ?, ?, ?)`,
  ),
  keyGetLatest: db.prepare<SigningKeyRow, []>(
    `SELECT * FROM oauth_signing_keys ORDER BY created_at DESC LIMIT 1`,
  ),
};

// ─── row types (raw sqlite shape) ─────────────────────────────────

type ClientRow = {
  client_id: string;
  client_name: string | null;
  redirect_uris: string;
  created_at: number;
};

type SessionRow = {
  id: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  state: string | null;
  scope: string;
  resource: string | null;
  siwe_nonce: string;
  wallet: string | null;
  created_at: number;
  expires_at: number;
};

type CodeRow = {
  code: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  scope: string;
  resource: string | null;
  wallet: string;
  created_at: number;
  expires_at: number;
};

type RefreshRow = {
  token: string;
  client_id: string;
  wallet: string;
  scope: string;
  resource: string | null;
  created_at: number;
  expires_at: number;
};

type SigningKeyRow = {
  kid: string;
  alg: string;
  jwk_private: string;
  created_at: number;
};

// ─── public types (unchanged API) ─────────────────────────────────

export type DcrClient = {
  client_id: string;
  client_name?: string;
  redirect_uris: string[];
  token_endpoint_auth_method: 'none';
  created_at: number;
};

export type AuthSession = {
  id: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  code_challenge_method: 'S256';
  state?: string;
  scope: string;
  resource?: string;
  siwe_nonce: string;
  wallet?: Address;
  created_at: number;
  expires_at: number;
};

export type AuthCode = {
  code: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  scope: string;
  resource?: string;
  wallet: Address;
  created_at: number;
  expires_at: number;
};

export type RefreshToken = {
  token: string;
  client_id: string;
  wallet: Address;
  scope: string;
  resource?: string;
  created_at: number;
  expires_at: number;
};

// ─── row → object converters ──────────────────────────────────────

function toClient(r: ClientRow): DcrClient {
  return {
    client_id: r.client_id,
    client_name: r.client_name ?? undefined,
    redirect_uris: JSON.parse(r.redirect_uris) as string[],
    token_endpoint_auth_method: 'none',
    created_at: r.created_at,
  };
}

function toSession(r: SessionRow): AuthSession {
  return {
    id: r.id,
    client_id: r.client_id,
    redirect_uri: r.redirect_uri,
    code_challenge: r.code_challenge,
    code_challenge_method: 'S256',
    state: r.state ?? undefined,
    scope: r.scope,
    resource: r.resource ?? undefined,
    siwe_nonce: r.siwe_nonce,
    wallet: (r.wallet as Address | null) ?? undefined,
    created_at: r.created_at,
    expires_at: r.expires_at,
  };
}

function toCode(r: CodeRow): AuthCode {
  return {
    code: r.code,
    client_id: r.client_id,
    redirect_uri: r.redirect_uri,
    code_challenge: r.code_challenge,
    scope: r.scope,
    resource: r.resource ?? undefined,
    wallet: r.wallet as Address,
    created_at: r.created_at,
    expires_at: r.expires_at,
  };
}

function toRefresh(r: RefreshRow): RefreshToken {
  return {
    token: r.token,
    client_id: r.client_id,
    wallet: r.wallet as Address,
    scope: r.scope,
    resource: r.resource ?? undefined,
    created_at: r.created_at,
    expires_at: r.expires_at,
  };
}

// ─── helpers ──────────────────────────────────────────────────────

const rand = (nBytes = 16) => randomBytes(nBytes).toString('hex');

function pruneAll(): void {
  const now = Date.now();
  stmts.sessionPrune.run(now);
  stmts.codePrune.run(now);
  stmts.refreshPrune.run(now);
}

// Run pruneAll on a 60s timer rather than on every issue/create call —
// expired-row cleanup doesn't need to be precise to the second, and 3
// DELETEs per /token request was wasteful at the rate-limit ceiling.
// Hot-reload safe: bun --hot re-evaluates this module, so we stash the
// timer on globalThis and clear the previous one before scheduling a new
// one. Otherwise old intervals accumulate across hot reloads.
const PRUNE_INTERVAL_MS = 60_000;
const _pruneSlot = globalThis as unknown as { __oauthPruneTimer?: ReturnType<typeof setInterval> };
if (_pruneSlot.__oauthPruneTimer) clearInterval(_pruneSlot.__oauthPruneTimer);
_pruneSlot.__oauthPruneTimer = setInterval(pruneAll, PRUNE_INTERVAL_MS);
_pruneSlot.__oauthPruneTimer.unref?.();

// ─── stores ───────────────────────────────────────────────────────

export const clientStore = {
  register(params: Pick<DcrClient, 'client_name' | 'redirect_uris'>): DcrClient {
    const c: DcrClient = {
      client_id: `c_${rand(12)}`,
      client_name: params.client_name,
      redirect_uris: params.redirect_uris,
      token_endpoint_auth_method: 'none',
      created_at: Date.now(),
    };
    stmts.clientInsert.run(
      c.client_id,
      c.client_name ?? null,
      JSON.stringify(c.redirect_uris),
      c.created_at,
    );
    return c;
  },
  get(id: string): DcrClient | undefined {
    const row = stmts.clientGet.get(id);
    return row ? toClient(row) : undefined;
  },
};

export const sessionStore = {
  create(
    params: Omit<AuthSession, 'id' | 'siwe_nonce' | 'created_at' | 'expires_at' | 'code_challenge_method'>,
  ): AuthSession {
    const now = Date.now();
    const s: AuthSession = {
      ...params,
      id: rand(16),
      code_challenge_method: 'S256',
      siwe_nonce: rand(16),
      created_at: now,
      expires_at: now + 10 * 60_000, // 10 min
    };
    stmts.sessionInsert.run(
      s.id,
      s.client_id,
      s.redirect_uri,
      s.code_challenge,
      s.state ?? null,
      s.scope,
      s.resource ?? null,
      s.siwe_nonce,
      s.created_at,
      s.expires_at,
    );
    return s;
  },
  get(id: string): AuthSession | undefined {
    const row = stmts.sessionGet.get(id);
    if (!row) return undefined;
    if (row.expires_at < Date.now()) {
      stmts.sessionDelete.run(id);
      return undefined;
    }
    return toSession(row);
  },
  setWallet(id: string, wallet: Address): AuthSession | undefined {
    const row = stmts.sessionGet.get(id);
    if (!row) return undefined;
    stmts.sessionSetWallet.run(wallet, id);
    return toSession({ ...row, wallet });
  },
  delete(id: string): boolean {
    stmts.sessionDelete.run(id);
    return true;
  },
};

export const codeStore = {
  issue(params: Omit<AuthCode, 'code' | 'created_at' | 'expires_at'>): AuthCode {
    const now = Date.now();
    const c: AuthCode = {
      ...params,
      code: rand(24),
      created_at: now,
      expires_at: now + 60_000, // 1 min
    };
    stmts.codeInsert.run(
      c.code,
      c.client_id,
      c.redirect_uri,
      c.code_challenge,
      c.scope,
      c.resource ?? null,
      c.wallet,
      c.created_at,
      c.expires_at,
    );
    return c;
  },
  consume(code: string): AuthCode | undefined {
    const row = stmts.codeGet.get(code);
    if (!row) return undefined;
    stmts.codeDelete.run(code); // single-use: always consume
    if (row.expires_at < Date.now()) return undefined;
    return toCode(row);
  },
};

export const refreshStore = {
  issue(params: Omit<RefreshToken, 'token' | 'created_at' | 'expires_at'>): RefreshToken {
    const now = Date.now();
    const r: RefreshToken = {
      ...params,
      token: rand(32),
      created_at: now,
      expires_at: now + 7 * 24 * 3600_000, // 7d
    };
    stmts.refreshInsert.run(
      r.token,
      r.client_id,
      r.wallet,
      r.scope,
      r.resource ?? null,
      r.created_at,
      r.expires_at,
    );
    return r;
  },
  consume(token: string): RefreshToken | undefined {
    const row = stmts.refreshGet.get(token);
    if (!row) return undefined;
    stmts.refreshDelete.run(token); // rotating: always consume
    if (row.expires_at < Date.now()) return undefined;
    return toRefresh(row);
  },
};

export type StoredSigningKey = {
  kid: string;
  alg: string;
  jwkPrivate: Record<string, unknown>;
  createdAt: number;
};

export const keyStore = {
  getLatest(): StoredSigningKey | undefined {
    const row = stmts.keyGetLatest.get();
    if (!row) return undefined;
    return {
      kid: row.kid,
      alg: row.alg,
      jwkPrivate: JSON.parse(row.jwk_private) as Record<string, unknown>,
      createdAt: row.created_at,
    };
  },
  insert(k: { kid: string; alg: string; jwkPrivate: Record<string, unknown> }): void {
    stmts.keyInsert.run(k.kid, k.alg, JSON.stringify(k.jwkPrivate), Date.now());
  },
};

export function _clearAll(): void {
  db.run(`DELETE FROM oauth_clients`);
  db.run(`DELETE FROM oauth_sessions`);
  db.run(`DELETE FROM oauth_auth_codes`);
  db.run(`DELETE FROM oauth_refresh_tokens`);
  db.run(`DELETE FROM oauth_signing_keys`);
}

/** Health check probe: throws if the sqlite handle is unusable. */
export function ping(): void {
  db.prepare('SELECT 1').get();
}

/** Graceful shutdown: flush + release file lock. */
export function closeDb(): void {
  try {
    db.close();
  } catch {
    // Already closed or process ending — ignore.
  }
}
