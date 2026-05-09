/**
 * PipelineQueue concurrency + fairness unit tests.
 *
 * Production wires this class to publicClient for the initial nonce
 * fetch; the optional NonceProvider constructor argument lets tests
 * inject a deterministic stub so the class can be exercised without
 * mocking the entire viem transport.
 *
 * Covers:
 *   - FIFO nonce assignment under concurrent submission
 *   - Per-fairness-key cap (RELAYER_QUEUE_PER_KEY_MAX, default 1)
 *   - Slot release on success and on error (no leaks)
 *   - Nonce re-fetch after sender error (force chain re-sync)
 *   - Local nonce increments without re-fetching on success
 *   - inFlightDistribution snapshot for /health metrics
 *   - Null fairness key bypasses the per-key cap (system-internal txs)
 */

import { test, expect } from 'bun:test';
import { PipelineQueue } from '../src/relayer.ts';

const okHash = '0xabc' as `0x${string}`;
const noopWait = async (): Promise<void> => {};
const okSend = async (): Promise<`0x${string}`> => okHash;

function constNonce(value: bigint) {
  return async () => value;
}

test('FIFO: concurrent submits receive strictly increasing nonces from the initial fetch', async () => {
  const q = new PipelineQueue(constNonce(100n));
  const nonces: bigint[] = [];
  await Promise.all(
    Array.from({ length: 5 }).map(() =>
      q.submit(null, async (n) => { nonces.push(n); return okHash; }, noopWait),
    ),
  );
  expect(nonces).toEqual([100n, 101n, 102n, 103n, 104n]);
});

test('successful submit increments local nonce — no re-fetch', async () => {
  let fetchCalls = 0;
  const q = new PipelineQueue(async () => { fetchCalls++; return 500n; });
  for (let i = 0; i < 3; i++) {
    await q.submit(null, okSend, noopWait);
  }
  expect(fetchCalls).toBe(1);
});

test('sender error → nextNonce reset → next submit re-fetches from chain', async () => {
  let fetchCalls = 0;
  const q = new PipelineQueue(async () => {
    fetchCalls++;
    return fetchCalls === 1 ? 100n : 200n;
  });

  await expect(
    q.submit(null, async () => { throw new Error('rpc down'); }, noopWait),
  ).rejects.toThrow('rpc down');
  expect(fetchCalls).toBe(1);

  let usedNonce: bigint | null = null;
  await q.submit(
    null,
    async (n) => { usedNonce = n; return okHash; },
    noopWait,
  );
  expect(fetchCalls).toBe(2);
  expect(usedNonce!).toBe(200n);
});

test('per-key cap: 2nd in-flight from the same key throws queue_full_for_caller', async () => {
  // Default RELAYER_QUEUE_PER_KEY_MAX = 1.
  const q = new PipelineQueue(constNonce(100n));

  // Hold the first submit pending so the second arrives while it's still in-flight.
  let releaseFirst!: () => void;
  const firstSettled = new Promise<void>((r) => { releaseFirst = r; });
  const firstWait = async (): Promise<void> => firstSettled;

  const first = q.submit('alice', okSend, firstWait);

  // Second submit from the same key with the first still pending → reject.
  // Match the structured error code (not the message text — message wording
  // may evolve, but the `code` field is part of the public RelayerError API).
  let caught: any;
  try {
    await q.submit('alice', okSend, noopWait);
  } catch (e) {
    caught = e;
  }
  expect(caught?.code).toBe('queue_full_for_caller');

  releaseFirst();
  await first;
});

test('per-key counter releases on success: same key may submit again sequentially', async () => {
  const q = new PipelineQueue(constNonce(100n));
  await q.submit('alice', okSend, noopWait);
  // Slot released; next submit from same key should go through.
  await q.submit('alice', okSend, noopWait);
});

test('per-key counter releases on error: same key may submit again sequentially', async () => {
  const q = new PipelineQueue(constNonce(100n));
  await expect(
    q.submit('alice', async () => { throw new Error('boom'); }, noopWait),
  ).rejects.toThrow('boom');
  // Even after error, the per-key slot must release.
  await q.submit('alice', okSend, noopWait);
});

test('null fairness key bypasses the per-key cap', async () => {
  const q = new PipelineQueue(constNonce(100n));

  // Hold every wait so all submits are simultaneously in-flight.
  let releaseAll!: () => void;
  const allDone = new Promise<void>((r) => { releaseAll = r; });
  const blockedWait = async (): Promise<void> => allDone;

  const promises = Array.from({ length: 10 }).map(() =>
    q.submit(null, okSend, blockedWait),
  );

  // Give the event loop a tick to let all 10 reach in-flight state.
  await new Promise((r) => setTimeout(r, 10));

  releaseAll();
  // None should have rejected with queue_full_for_caller.
  await expect(Promise.all(promises)).resolves.toBeDefined();
});

test('inFlightDistribution snapshot reports distinct keys + max per-key count', async () => {
  const q = new PipelineQueue(constNonce(100n));

  let release!: () => void;
  const blocked = new Promise<void>((r) => { release = r; });
  const blockedWait = async (): Promise<void> => blocked;

  // One submit each for alice, bob, carol.
  const a = q.submit('alice', okSend, blockedWait);
  const b = q.submit('bob', okSend, blockedWait);
  const c = q.submit('carol', okSend, blockedWait);

  await new Promise((r) => setTimeout(r, 10));
  const dist = q.inFlightDistribution;
  expect(dist.keys).toBe(3);
  expect(dist.max).toBe(1);
  expect(q.size).toBe(3);

  release();
  await Promise.all([a, b, c]);

  // After all settle, distribution returns to zero.
  expect(q.inFlightDistribution.keys).toBe(0);
  expect(q.size).toBe(0);
});
