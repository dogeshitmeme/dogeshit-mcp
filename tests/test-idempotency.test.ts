/**
 * Idempotency cache unit tests.
 *
 * Covers:
 *   - First call executes; second within TTL returns cached promise
 *   - Different keys are independent
 *   - After TTL, fresh execution
 *   - Concurrent identical calls share one execution
 *   - Failures are also cached (retry sees same error, no re-execution)
 *   - _clear() resets state
 */

import { test, expect } from 'bun:test';
import { createIdempotencyCache } from '../src/mcp/idempotency.ts';

test('first call executes the function; result cached', async () => {
  const cache = createIdempotencyCache<number>(1000);
  let calls = 0;
  const r = cache.dedupe('k', async () => ++calls);
  expect(r.cached).toBe(false);
  expect(await r.promise).toBe(1);
  expect(calls).toBe(1);
});

test('second identical call within TTL returns cached promise', async () => {
  const cache = createIdempotencyCache<number>(1000);
  let calls = 0;
  const a = cache.dedupe('k', async () => ++calls);
  const b = cache.dedupe('k', async () => ++calls);
  expect(a.cached).toBe(false);
  expect(b.cached).toBe(true);
  expect(await a.promise).toBe(1);
  expect(await b.promise).toBe(1);
  expect(calls).toBe(1); // second fn never ran
});

test('different keys do not share', async () => {
  const cache = createIdempotencyCache<number>(1000);
  let calls = 0;
  const a = cache.dedupe('k1', async () => ++calls);
  const b = cache.dedupe('k2', async () => ++calls);
  expect(a.cached).toBe(false);
  expect(b.cached).toBe(false);
  expect(await a.promise).toBe(1);
  expect(await b.promise).toBe(2);
});

test('after TTL, fresh call executes again', async () => {
  const cache = createIdempotencyCache<number>(50);
  let calls = 0;
  const a = cache.dedupe('k', async () => ++calls);
  await a.promise;
  await new Promise((r) => setTimeout(r, 80));
  const b = cache.dedupe('k', async () => ++calls);
  expect(b.cached).toBe(false);
  expect(await b.promise).toBe(2);
  expect(calls).toBe(2);
});

test('concurrent identical calls share one execution', async () => {
  const cache = createIdempotencyCache<number>(1000);
  let calls = 0;
  // First call has a slow body; second arrives while first is in-flight.
  const a = cache.dedupe('k', async () => {
    calls++;
    await new Promise((r) => setTimeout(r, 30));
    return 42;
  });
  const b = cache.dedupe('k', async () => ++calls + 100);
  expect(b.cached).toBe(true);
  const [ra, rb] = await Promise.all([a.promise, b.promise]);
  expect(ra).toBe(42);
  expect(rb).toBe(42);
  expect(calls).toBe(1);
});

test('failed promise is also cached; retry sees same error', async () => {
  const cache = createIdempotencyCache<number>(1000);
  let calls = 0;
  const a = cache.dedupe('k', async () => {
    calls++;
    throw new Error('boom');
  });
  const b = cache.dedupe('k', async () => {
    calls++;
    return 99;
  });
  expect(b.cached).toBe(true);
  await expect(a.promise).rejects.toThrow('boom');
  await expect(b.promise).rejects.toThrow('boom');
  expect(calls).toBe(1); // second fn never ran
});

test('_clear() drops all entries', async () => {
  const cache = createIdempotencyCache<number>(1000);
  let calls = 0;
  await cache.dedupe('k', async () => ++calls).promise;
  cache._clear();
  const r = cache.dedupe('k', async () => ++calls);
  expect(r.cached).toBe(false);
  expect(await r.promise).toBe(2);
});
