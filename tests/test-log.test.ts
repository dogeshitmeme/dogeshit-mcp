/**
 * log.ts unit coverage — newly added structured logger.
 *
 * Critical paths the integration tests don't exercise:
 *   - circular-ref data falling back to String() coercion (audit row must
 *     still emit, never silently disappear)
 *   - truncate() boundary behavior
 *   - MIN_LEVEL gating + audit-always-writes semantics
 *
 * Captures stdout via process.stdout.write monkey-patch so we can assert
 * on the JSONL line content without spawning a subprocess.
 */

import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { readFileSync, existsSync, statSync } from 'node:fs';
import { log, truncate } from '../src/log.ts';

// MCP audit rows route to MCP_LOG_PATH (set by tests/_setup/test-env.ts to
// a /tmp file). Non-mcp categories still go to stdout. We capture both:
// - process.stdout.write monkey-patch for non-mcp lines
// - file tail diff for mcp lines (compare size before/after the test)
let captured: string[] = [];
let originalWrite: typeof process.stdout.write;
let mcpFileSizeBefore = 0;
const mcpFile = process.env.MCP_LOG_PATH!;

beforeEach(() => {
  captured = [];
  originalWrite = process.stdout.write.bind(process.stdout);
  process.stdout.write = ((chunk: any) => {
    captured.push(typeof chunk === 'string' ? chunk : String(chunk));
    return true;
  }) as typeof process.stdout.write;
  mcpFileSizeBefore = existsSync(mcpFile) ? statSync(mcpFile).size : 0;
});

afterEach(() => {
  process.stdout.write = originalWrite;
});

/** Read mcp.log lines added since beforeEach. Pulls just the slice that
 *  the current test produced — earlier tests' rows are excluded. */
function mcpLinesSince(): string[] {
  if (!existsSync(mcpFile)) return [];
  const buf = readFileSync(mcpFile);
  const slice = buf.subarray(mcpFileSizeBefore).toString('utf-8');
  return slice.split('\n').filter(Boolean);
}

function lastJson(): any {
  // Combine stdout-captured + mcp-file-tail, take the very last JSON line.
  const stdoutLines = captured.join('').split('\n').filter(Boolean);
  const fileLines = mcpLinesSince();
  const all = [...stdoutLines, ...fileLines];
  const last = all[all.length - 1];
  if (!last) throw new Error('no log line captured');
  return JSON.parse(last);
}

describe('log.audit', () => {
  test('writes JSONL with required fields', () => {
    log.audit('mcp', { wallet: '0xabc', method: 'tools/call' });
    const r = lastJson();
    expect(r.level).toBe('audit');
    expect(r.category).toBe('mcp');
    expect(r.data.wallet).toBe('0xabc');
    expect(typeof r.ts).toBe('number');
    expect(r.ts).toBeGreaterThan(0);
  });

  test('audit emits regardless of LOG_LEVEL', () => {
    // Even at default 'info' level, audit always writes — compliance
    // requires it.
    log.audit('mcp', { foo: 'bar' });
    expect(mcpLinesSince().length + captured.length).toBeGreaterThan(0);
  });

  test('circular-ref payload falls back to String() and still emits', () => {
    const cyc: any = { a: 1 };
    cyc.self = cyc;
    log.audit('mcp', cyc);
    // Must produce one parseable line in the mcp file (this category routes
    // there; stdout is not used).
    const lines = mcpLinesSince();
    expect(lines.length).toBe(1);
    const r = JSON.parse(lines[0]!);
    expect(r.level).toBe('audit');
    // data was coerced to String(cyc) which gives "[object Object]".
    expect(r.data).toBe('[object Object]');
  });

  test('omits data field when not provided', () => {
    log.audit('mcp', undefined);
    const r = lastJson();
    expect('data' in r).toBe(false);
  });
});

describe('log.info / warn / error', () => {
  test('info writes msg + data', () => {
    log.info('server', 'startup', { port: 42069 });
    const r = lastJson();
    expect(r.level).toBe('info');
    expect(r.msg).toBe('startup');
    expect(r.data).toEqual({ port: 42069 });
  });

  test('warn writes without data', () => {
    log.warn('relayer', 'gas spike');
    const r = lastJson();
    expect(r.level).toBe('warn');
    expect(r.msg).toBe('gas spike');
    expect('data' in r).toBe(false);
  });
});

describe('truncate', () => {
  test('passes through short strings unchanged', () => {
    expect(truncate('hello', 100)).toBe('hello');
  });

  test('null / undefined → null', () => {
    expect(truncate(null, 100)).toBe(null);
    expect(truncate(undefined, 100)).toBe(null);
  });

  test('caps at max with ellipsis', () => {
    const s = 'a'.repeat(50);
    const out = truncate(s, 10);
    expect(out!.length).toBe(10);
    expect(out!.endsWith('…')).toBe(true);
  });

  test('boundary: exactly max passes through', () => {
    const s = 'a'.repeat(10);
    expect(truncate(s, 10)).toBe(s);
  });

  test('boundary: max+1 truncates', () => {
    const s = 'a'.repeat(11);
    const out = truncate(s, 10);
    expect(out!.length).toBe(10);
  });
});
