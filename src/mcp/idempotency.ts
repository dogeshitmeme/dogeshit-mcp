/**
 * In-memory idempotency cache: same key within TTL returns the same Promise.
 *
 * Used to dedupe mutating MCP tool calls when the MCP client retries on
 * network timeout. The first call's Promise is cached and re-returned for
 * any retry within the window — both successes AND failures are deduped:
 * `receipt_timeout` failures genuinely don't tell us whether the tx
 * eventually landed, so a blind retry could double-spend. Returning the
 * cached error is the safer answer.
 *
 * Single-process, in-memory. Lost on restart, which is fine — typical
 * client retry windows (seconds to ~30s) are shorter than restart
 * downtime, so a restart-then-retry will get a fresh attempt anyway.
 *
 * Memory bound: hard cap of 10K entries with oldest-first eviction.
 * Per-wallet rate limits make hitting the cap from legitimate traffic
 * essentially impossible; the cap is for adversarial / accidental flood.
 */

type Cached<T> = { promise: Promise<T>; expiresAt: number };

const MAX_ENTRIES = 10_000;
const GC_INTERVAL_MS = 60_000;

export type DedupeResult<T> = { promise: Promise<T>; cached: boolean };

export function createIdempotencyCache<T>(ttlMs: number) {
  const cache = new Map<string, Cached<T>>();

  // Background GC. `unref` so it never keeps the process alive.
  const timer = setInterval(() => {
    const now = Date.now();
    for (const [k, v] of cache) {
      if (v.expiresAt < now) cache.delete(k);
    }
  }, GC_INTERVAL_MS);
  timer.unref?.();

  function dedupe(key: string, fn: () => Promise<T>): DedupeResult<T> {
    const now = Date.now();
    const existing = cache.get(key);
    if (existing && existing.expiresAt > now) {
      return { promise: existing.promise, cached: true };
    }

    if (cache.size >= MAX_ENTRIES) {
      // Evict oldest. Map iteration order = insertion order, so first key
      // is the oldest insert. Cheap O(1) eviction without sorting.
      const oldest = cache.keys().next().value;
      if (oldest !== undefined) cache.delete(oldest);
    }

    const promise = fn();
    cache.set(key, { promise, expiresAt: now + ttlMs });
    // Attach a noop catch so an unawaited rejection (e.g. caller never
    // touches `.promise`) doesn't trigger Node's unhandled-rejection
    // warning. The cached promise itself still rejects normally when
    // a retry awaits it.
    promise.catch(() => {});
    return { promise, cached: false };
  }

  function _clear(): void {
    cache.clear();
  }

  return { dedupe, _clear };
}
