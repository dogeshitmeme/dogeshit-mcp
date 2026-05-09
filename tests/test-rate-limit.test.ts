/**
 * Rate-limit unit tests. Uses bun:test — no backend process needed.
 *
 * Covers:
 *   - consume() allows up to capacity then rejects
 *   - retryAfterMs roughly matches refill rate
 *   - tokens refill over time (sleep-based, short windows)
 *   - separate keys don't share buckets
 *   - separate names don't share buckets
 */

import { test, expect, beforeEach } from 'bun:test';
import { consume, _resetBuckets } from '../src/rate-limit.ts';

beforeEach(() => _resetBuckets());

test('consume allows exactly capacity calls in the burst', () => {
  const limit = { capacity: 3, windowMs: 60_000 };
  const results = [0, 1, 2, 3, 4].map(() => consume('t1', 'k', limit));
  expect(results[0]!.allowed).toBe(true);
  expect(results[1]!.allowed).toBe(true);
  expect(results[2]!.allowed).toBe(true);
  expect(results[3]!.allowed).toBe(false);
  expect(results[4]!.allowed).toBe(false);
});

test('retryAfterMs matches refill rate', () => {
  const limit = { capacity: 2, windowMs: 1000 }; // 2 tokens per second
  consume('t2', 'k', limit);
  consume('t2', 'k', limit);
  const r = consume('t2', 'k', limit);
  expect(r.allowed).toBe(false);
  if (!r.allowed) {
    // refillPerMs = 2/1000 = 0.002. need 1 token → ~500ms.
    expect(r.retryAfterMs).toBeGreaterThan(400);
    expect(r.retryAfterMs).toBeLessThan(600);
  }
});

test('tokens refill over time', async () => {
  const limit = { capacity: 2, windowMs: 200 }; // full refill in 200ms
  expect(consume('t3', 'k', limit).allowed).toBe(true);
  expect(consume('t3', 'k', limit).allowed).toBe(true);
  expect(consume('t3', 'k', limit).allowed).toBe(false);
  await new Promise((r) => setTimeout(r, 250));
  // Should have at least ~2 tokens refilled.
  expect(consume('t3', 'k', limit).allowed).toBe(true);
  expect(consume('t3', 'k', limit).allowed).toBe(true);
  expect(consume('t3', 'k', limit).allowed).toBe(false);
});

test('separate keys have separate buckets', () => {
  const limit = { capacity: 1, windowMs: 60_000 };
  expect(consume('t4', 'alice', limit).allowed).toBe(true);
  expect(consume('t4', 'alice', limit).allowed).toBe(false);
  expect(consume('t4', 'bob', limit).allowed).toBe(true);
});

test('separate names have separate buckets', () => {
  const limit = { capacity: 1, windowMs: 60_000 };
  expect(consume('nameA', 'k', limit).allowed).toBe(true);
  expect(consume('nameA', 'k', limit).allowed).toBe(false);
  expect(consume('nameB', 'k', limit).allowed).toBe(true);
});

test('remaining decreases', () => {
  const limit = { capacity: 5, windowMs: 60_000 };
  const a = consume('t6', 'k', limit);
  const b = consume('t6', 'k', limit);
  if (a.allowed && b.allowed) {
    expect(a.remaining).toBe(4);
    expect(b.remaining).toBe(3);
  } else {
    throw new Error('expected both allowed');
  }
});
