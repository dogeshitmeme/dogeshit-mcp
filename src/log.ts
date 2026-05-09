/**
 * Global structured logger — one JSONL line per record to stdout, dev.sh
 * redirects to .dev/<process>.log.
 *
 * Usage:
 *   import { log } from './log.ts';
 *   log.info('server',  'startup', { port: 42069 });
 *   log.warn('relayer', 'nonce gap detected', { expected: 7, got: 9 });
 *   log.error('mcp',    'tool failed', { tool: 'token_mint', err: e.message });
 *   log.audit('mcp',    { ts, wallet, method, ... });   // audit row (no msg)
 *
 * Category routing:
 *   Each line lands in exactly one destination, no duplication:
 *     routed (CATEGORY_LOG_PATHS): writes only to the dedicated file
 *       mcp → .dev/mcp.log
 *     unrouted: writes to stdout (dev.sh redirect → .dev/backend.log)
 *
 *   The previous dual-write made backend.log also collect mcp rows; once
 *   audit volume picked up, tail -f backend.log was drowned in mcp noise.
 *   Now backend.log is clean; for mcp use .dev/mcp.log directly.
 *
 * To grep / jq:
 *   tail -f .dev/mcp.log | jq -c '.data'    # all mcp audit
 *   tail -f .dev/backend.log | jq -c        # other categories
 *   grep '"level":"audit"' .dev/mcp.log | jq -c '.data'
 *
 * Fields:
 *   ts        epoch ms
 *   level     debug | info | warn | error | audit
 *   category  free-form string, recommend a fixed short set: server / relayer / mcp / oauth
 *   msg       short human-readable description; omitted for audit rows
 *   data      free-form payload, falls back to String(data) when not serializable
 */

import { mkdirSync, openSync, writeSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'audit';

// Anchor relative paths to project root (this file's location), not the
// process cwd. Backend's cwd is `<root>/backend` per dev.sh, so a bare
// `.dev/mcp.log` would land at `<root>/backend/.dev/mcp.log` — wrong dir.
// `import.meta.dirname` here is `<root>/backend/src`; ../.. = `<root>`.
const PROJECT_ROOT = resolve(import.meta.dirname, '..', '..');

// Category-routed: line goes to ONE place. If category has a dedicated
// path here, only the file gets it; otherwise the line goes to stdout
// (dev.sh redirect → backend.log). Add new routes here as needed
// (oauth, relayer, ...).
const CATEGORY_LOG_PATHS: Record<string, string> = {
  mcp: process.env.MCP_LOG_PATH ?? resolve(PROJECT_ROOT, '.dev', 'mcp.log'),
};

// Hot-reload safe: stash open fds on globalThis so bun --hot doesn't leak
// a fd per save. fds stay open for the process lifetime; SIGTERM handler
// in server.ts doesn't need to close them — kernel reaps on exit + JSONL
// append is atomic up to PIPE_BUF so partial writes aren't possible at
// our line sizes (< 4KB).
const _logSlot = globalThis as unknown as {
  __logCategoryFds?: Map<string, number>;
};
_logSlot.__logCategoryFds ??= new Map();

function categoryFd(category: string): number | null {
  const path = CATEGORY_LOG_PATHS[category];
  if (!path) return null;
  const cached = _logSlot.__logCategoryFds!.get(category);
  if (cached != null) return cached;
  try {
    mkdirSync(dirname(path), { recursive: true });
    const fd = openSync(path, 'a');
    _logSlot.__logCategoryFds!.set(category, fd);
    return fd;
  } catch {
    // Disk error / permission denial — fall back to stdout rather
    // than crash the request path. backend.log via stdout is unaffected.
    return null;
  }
}

export type LogRecord = {
  ts: number;
  level: LogLevel;
  category: string;
  msg?: string;
  data?: unknown;
};

const LEVEL_RANK: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
  audit: 50,
};

const MIN_LEVEL =
  LEVEL_RANK[(process.env.LOG_LEVEL as LogLevel) ?? ''] ?? LEVEL_RANK.info;

function emit(level: LogLevel, category: string, msg: string | undefined, data: unknown): void {
  // audit always writes, not suppressed by LOG_LEVEL (audit = compliance, can't be disabled by debug mode)
  if (level !== 'audit' && LEVEL_RANK[level] < MIN_LEVEL) return;
  const r: LogRecord = { ts: Date.now(), level, category };
  if (msg !== undefined) r.msg = msg;
  if (data !== undefined) r.data = data;
  // Single stringify on the happy path. If `data` has a circular ref the
  // first call throws; retry once with String() coercion on the offending
  // field so the audit row still goes out instead of disappearing.
  let line: string;
  try {
    line = JSON.stringify(r);
  } catch {
    r.data = data === undefined ? undefined : String(data);
    line = JSON.stringify(r);
  }
  // Routing rule:
  //   - if the category has a dedicated file (CATEGORY_LOG_PATHS), write
  //     ONLY to that file. The line should NOT also appear in stdout/
  //     backend.log — duplicating noise made tail -f .dev/backend.log
  //     hard to read once mcp audit volume picked up.
  //   - otherwise write to stdout (dev.sh redirects → .dev/backend.log).
  // Either way, exactly one destination per line.
  const out = line + '\n';
  const fd = categoryFd(category);
  if (fd != null) {
    try { writeSync(fd, out); } catch { /* fd died — drop on the floor */ }
  } else {
    process.stdout.write(out);
  }
}

export const log = {
  debug: (category: string, msg: string, data?: unknown) => emit('debug', category, msg, data),
  info: (category: string, msg: string, data?: unknown) => emit('info', category, msg, data),
  warn: (category: string, msg: string, data?: unknown) => emit('warn', category, msg, data),
  error: (category: string, msg: string, data?: unknown) => emit('error', category, msg, data),
  audit: (category: string, data: unknown) => emit('audit', category, undefined, data),
};

/** Prevent oversized strings from blowing up a single line — call before logging. */
export function truncate(s: string | null | undefined, max: number): string | null {
  if (s == null) return null;
  return s.length > max ? s.slice(0, max - 1) + '…' : s;
}
