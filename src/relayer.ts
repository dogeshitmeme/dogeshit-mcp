import {
  encodeFunctionData,
  type Address,
  type Hex,
  type SignedAuthorization,
} from 'viem';
import {
  config,
  MINT_DELEGATE_ABI,
  TOKEN_ABI,
  publicClient,
  relayerAccount,
  relayerClient,
} from './config.ts';
import { RelayerError } from './errors.ts';

/**
 * Pipelined relayer queue. Throughput optimization over the old SerialQueue:
 *
 *   SerialQueue: submit → wait-receipt → release next. Blocked by block time.
 *   PipelineQueue: submit (serialized) → release nonce → next submits NOW,
 *                  receipt waits happen in parallel.
 *
 * Result: on mainnet (12s blocks) throughput jumps from ~1/12s to ~1 tx per
 * submission-roundtrip (~50ms) — limited only by in-flight cap.
 *
 * Flow per request:
 *   1. Acquire submit lock (strict FIFO — protects nonce ordering)
 *   2. Lazy-read on-chain nonce if unknown
 *   3. Call sender(nonce) → returns tx hash
 *   4. Increment local nonce, release lock
 *   5. Wait for receipt (OUTSIDE lock — doesn't block next caller)
 *
 * Failure policy:
 *   - sender throws → reset local nonce to null so next caller re-reads chain
 *   - receipt wait times out → surface receipt_timeout to this caller only;
 *     nonce was consumed on-chain (submitted), other calls unaffected
 */
const QUEUE_MAX_INFLIGHT = Number(process.env.RELAYER_QUEUE_MAX ?? 50);
// Per-fairness-key cap: a single caller may only have ONE in-flight tx
// at a time. Real users wait for their mint to confirm before asking
// for the next; claude.ai's transport-timeout retries hit the MCP
// idempotency cache (60s) BEFORE the queue, so they never produce a
// second in-flight here. Serializing per wallet means QUEUE_MAX_INFLIGHT
// slots serve QUEUE_MAX_INFLIGHT distinct callers — maximum concurrency
// across users, zero head-of-line blocking from any one of them.
// The per-wallet rate limit (60/min in mcp/server.ts) caps frequency;
// this caps simultaneous depth at the strictest possible 1.
const QUEUE_MAX_PER_KEY = Number(process.env.RELAYER_QUEUE_PER_KEY_MAX ?? 1);
const TASK_TIMEOUT_MS = Number(process.env.RELAYER_TASK_TIMEOUT_MS ?? 120_000);

/**
 * Initial-nonce provider. Production wires this to publicClient via the
 * default below; tests inject a stub so the class can be exercised
 * without mocking the entire viem transport.
 */
export type NonceProvider = () => Promise<bigint>;

const defaultNonceProvider: NonceProvider = async () => {
  const n = await publicClient.getTransactionCount({
    address: relayerAccount.address,
    blockTag: 'pending',
  });
  return BigInt(n);
};

export class PipelineQueue {
  private nextNonce: bigint | null = null;
  private submitLock: Promise<void> = Promise.resolve();
  private inFlight = 0;
  private inFlightByKey = new Map<string, number>();
  private readonly fetchInitialNonce: NonceProvider;

  constructor(fetchInitialNonce: NonceProvider = defaultNonceProvider) {
    this.fetchInitialNonce = fetchInitialNonce;
  }

  get size(): number {
    return this.inFlight;
  }

  /** Snapshot of per-key in-flight counts. Used by /health metrics. */
  get inFlightDistribution(): { keys: number; max: number } {
    let max = 0;
    for (const n of this.inFlightByKey.values()) if (n > max) max = n;
    return { keys: this.inFlightByKey.size, max };
  }

  async submit<T>(
    fairnessKey: string | null,
    send: (nonce: bigint) => Promise<Hex>,
    wait: (hash: Hex, nonce: bigint) => Promise<T>,
  ): Promise<T> {
    if (this.inFlight >= QUEUE_MAX_INFLIGHT) {
      throw new RelayerError(
        'queue_full',
        `relayer in-flight ${this.inFlight}/${QUEUE_MAX_INFLIGHT} — retry later`,
        { inFlight: this.inFlight, max: QUEUE_MAX_INFLIGHT },
      );
    }
    if (fairnessKey !== null) {
      const perKey = this.inFlightByKey.get(fairnessKey) ?? 0;
      if (perKey >= QUEUE_MAX_PER_KEY) {
        throw new RelayerError(
          'queue_full_for_caller',
          `caller has ${perKey}/${QUEUE_MAX_PER_KEY} in-flight relayer txs — wait for a previous one to settle`,
          { inFlight: perKey, max: QUEUE_MAX_PER_KEY },
        );
      }
      this.inFlightByKey.set(fairnessKey, perKey + 1);
    }
    this.inFlight += 1;

    // Critical section: serialize nonce reservation + send RPC
    const prev = this.submitLock;
    let release!: () => void;
    this.submitLock = new Promise<void>((r) => { release = r; });
    await prev;

    let hash: Hex;
    let nonceUsed: bigint;
    try {
      nonceUsed = await this.getNextNonce();
      hash = await withTimeout(() => send(nonceUsed), TASK_TIMEOUT_MS);
      this.nextNonce = nonceUsed + 1n;
    } catch (e) {
      this.nextNonce = null; // force chain re-sync on next submit
      this.releaseSlot(fairnessKey);
      release();
      throw e;
    }
    release();

    // Outside lock: receipt wait runs in parallel with next submission
    try {
      return await wait(hash, nonceUsed);
    } finally {
      this.releaseSlot(fairnessKey);
    }
  }

  private releaseSlot(fairnessKey: string | null): void {
    this.inFlight -= 1;
    if (fairnessKey === null) return;
    const perKey = this.inFlightByKey.get(fairnessKey) ?? 1;
    if (perKey <= 1) this.inFlightByKey.delete(fairnessKey);
    else this.inFlightByKey.set(fairnessKey, perKey - 1);
  }

  private async getNextNonce(): Promise<bigint> {
    if (this.nextNonce === null) {
      this.nextNonce = await this.fetchInitialNonce();
    }
    return this.nextNonce;
  }
}

function withTimeout<T>(fn: () => Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new RelayerError('task_timeout', `relayer task exceeded ${ms}ms budget`, { timeoutMs: ms }));
    }, ms);
    fn().then(
      (v) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(v);
      },
      (e) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(e);
      },
    );
  });
}

const queue = new PipelineQueue();

/** Snapshot of relayer queue state — exposed to /health for monitoring. */
export function queueStats(): {
  inFlight: number;
  max: number;
  perKeyMax: number;
  distinctKeys: number;
  largestPerKey: number;
} {
  const dist = queue.inFlightDistribution;
  return {
    inFlight: queue.size,
    max: QUEUE_MAX_INFLIGHT,
    perKeyMax: QUEUE_MAX_PER_KEY,
    distinctKeys: dist.keys,
    largestPerKey: dist.max,
  };
}

export type DelegationStatus =
  | { delegated: true; target: Address; isOurs: boolean }
  | { delegated: false; target: null; isOurs: false };

/** Read EOA code and parse EIP-7702 delegation designator. */
export async function getDelegationStatus(address: Address): Promise<DelegationStatus> {
  const code = await publicClient.getCode({ address });
  if (!code || code === '0x' || code.length !== 2 + 46) {
    // 23 bytes = 46 hex chars + "0x" prefix
    return { delegated: false, target: null, isOurs: false };
  }
  if (!code.toLowerCase().startsWith('0xef0100')) {
    return { delegated: false, target: null, isOurs: false };
  }
  const target = `0x${code.slice(8)}` as Address;
  const isOurs = target.toLowerCase() === config.mintDelegate.toLowerCase();
  return { delegated: true, target, isOurs };
}

export async function getBalance(address: Address): Promise<bigint> {
  return publicClient.readContract({
    address: config.token,
    abi: TOKEN_ABI,
    functionName: 'balanceOf',
    args: [address],
  }) as Promise<bigint>;
}

export async function getTotalSupply(): Promise<bigint> {
  return publicClient.readContract({
    address: config.token,
    abi: TOKEN_ABI,
    functionName: 'totalSupply',
  }) as Promise<bigint>;
}

/**
 * Token-level immutable constants, never change after deploy. prewarmImmutables()
 * fetches once at startup; all subsequent reads come from memory (zero RPC).
 *   public mint cap = MAX_TOTAL_MINTS × MINT_AMOUNT   (21,000 × 10M = 210B)
 *   baselineSupply  = LP_RESERVE + TEAM_AMOUNT        (210.69B, day-0 pre-mint)
 *   maxSupply       = public mint cap + baselineSupply (= 420.69B)
 *   totalSupply(t)  = baselineSupply + totalMints(t) × MINT_AMOUNT   ← caller computes
 *   remaining(t)    = MAX_TOTAL_MINTS - totalMints(t)               ← caller computes
 *   quota(addr, t)  = MAX_PER_WALLET - mintsOf(addr, t)             ← caller computes
 */
export type TokenConsts = {
  maxTotalMints: bigint;
  mintAmount: bigint;
  maxPerWallet: bigint;
  baselineSupply: bigint;
  maxSupply: bigint;
};
let _tokenConstsCache: TokenConsts | null = null;
export async function getTokenConsts(): Promise<TokenConsts> {
  if (_tokenConstsCache !== null) return _tokenConstsCache;
  const [maxMints, mintAmount, maxPerWallet, lpReserve, teamAmount] = await Promise.all([
    publicClient.readContract({ address: config.token, abi: TOKEN_ABI, functionName: 'MAX_TOTAL_MINTS' }),
    publicClient.readContract({ address: config.token, abi: TOKEN_ABI, functionName: 'MINT_AMOUNT' }),
    publicClient.readContract({ address: config.token, abi: TOKEN_ABI, functionName: 'MAX_PER_WALLET' }),
    publicClient.readContract({ address: config.token, abi: TOKEN_ABI, functionName: 'LP_RESERVE' }),
    publicClient.readContract({ address: config.token, abi: TOKEN_ABI, functionName: 'TEAM_AMOUNT' }),
  ]) as [bigint, bigint, bigint, bigint, bigint];
  const baselineSupply = lpReserve + teamAmount;
  _tokenConstsCache = {
    maxTotalMints: maxMints,
    mintAmount,
    maxPerWallet,
    baselineSupply,
    maxSupply: maxMints * mintAmount + baselineSupply,
  };
  return _tokenConstsCache;
}

export async function getMaxSupply(): Promise<bigint> {
  return (await getTokenConsts()).maxSupply;
}

/** 1 RPC. immutable parts (cap/mintAmount) go through getTokenConsts() cache. */
export async function getTotalMints(): Promise<bigint> {
  return publicClient.readContract({
    address: config.token, abi: TOKEN_ABI, functionName: 'totalMints',
  }) as Promise<bigint>;
}

/** 1 RPC. immutable maxPerWallet goes through getTokenConsts() cache. */
export async function getMintsOf(address: Address): Promise<bigint> {
  return publicClient.readContract({
    address: config.token, abi: TOKEN_ABI, functionName: 'mintsOf', args: [address],
  }) as Promise<bigint>;
}

// FEE_WEI is immutable in the MintDelegate contract, never changes after deploy.
// prewarmImmutables() fetches once at startup; subsequent reads come from memory (zero RPC).
let _feeWeiCache: bigint | null = null;

export async function getFeeWei(): Promise<bigint> {
  if (_feeWeiCache !== null) return _feeWeiCache;
  _feeWeiCache = (await publicClient.readContract({
    address: config.mintDelegate, abi: MINT_DELEGATE_ABI, functionName: 'FEE_WEI',
  })) as bigint;
  return _feeWeiCache;
}

/** Called once at startup, prewarms FEE_WEI + token immutables into memory. */
export async function prewarmImmutables(): Promise<void> {
  await Promise.all([getFeeWei(), getTokenConsts()]);
}

/**
 * Gas price ceiling for any relayer-submitted tx. All sends cap their
 * maxFeePerGas here; if the current baseFee would push us above the cap,
 * we refuse the send entirely rather than paying more than budgeted.
 *
 * REQUIRED env: RELAYER_MAX_FEE_GWEI (decimal string, e.g. "30").
 * No default — operator MUST pick a value appropriate for their chain
 * and traffic profile. A hardcoded default would either be wrong for
 * mainnet (too low → all txs revert at cap before mining) or wrong for
 * L2s (too high → wasted ETH per tx). Fail fast at boot.
 */
const _maxFeeGweiRaw = process.env.RELAYER_MAX_FEE_GWEI;
if (!_maxFeeGweiRaw) {
  throw new Error(
    'Missing env: RELAYER_MAX_FEE_GWEI (decimal gwei, e.g. "30" for mainnet, "0.1" for an L2). ' +
      'No default — pick a value that comfortably exceeds your chain\'s typical basefee.',
  );
}
const _maxFeeGwei = parseFloat(_maxFeeGweiRaw);
if (!(_maxFeeGwei > 0) || !Number.isFinite(_maxFeeGwei)) {
  throw new Error(`Invalid RELAYER_MAX_FEE_GWEI=${_maxFeeGweiRaw} (expected positive decimal)`);
}
const MAX_FEE_PER_GAS_WEI = BigInt(Math.round(_maxFeeGwei * 1e9));
// Tip stays small — 0.01 gwei covers inclusion on mainnet under normal conditions.
// Stuck-tx replacement (waitOrReplace) bumps both base + tip by EIP-1559
// minimum (+10%) per attempt; starting low is fine.
const MAX_PRIORITY_FEE_PER_GAS_WEI = 10_000_000n;

/**
 * Explicit gas limit for relayer txs.
 *
 * Why not rely on viem's auto estimation?
 *   - We replace stuck txs with higher gas price; the new tx must carry a
 *     gas limit large enough for the fully-expanded execution path too.
 *   - Estimating per-tx adds an RPC round-trip; constants are simpler and
 *     safer for known call shapes.
 *
 * gasUsed is billed on ACTUAL consumption, not the limit (EIP-1559).
 */
/**
 * Mint gas limit — dynamic by `count`:
 *   count=1   → 200k  (mainnet observed ~170k for single mint, +18% headroom)
 *   count=N>1 → 200k + (N-1) × 10k
 *   count=10  → 290k  (forge test batchMint(10) = 183k, mainnet ~217k with overhead,
 *                      so 290k = ~33% headroom)
 * Marginal cost per extra slot is small (~5k actual) because totalMints/mintsOf
 * SSTORE is warm after the first iteration; 10k/slot gives 2× safety margin.
 */
function txGasLimitMint(count: number): bigint {
  return 200_000n + BigInt(Math.max(0, count - 1)) * 10_000n;
}
/** Revoke — just auth-to-0x0, no inner call. 100k is ample. */
const TX_GAS_LIMIT_REVOKE = 100_000n;

/** Gas fee fields every sendTransaction() must pass. */
const GAS_CAP = {
  maxFeePerGas: MAX_FEE_PER_GAS_WEI,
  maxPriorityFeePerGas: MAX_PRIORITY_FEE_PER_GAS_WEI,
};

/**
 * Wait for a receipt with a hard timeout. NO replacement, NO bumping —
 * if our initial cap doesn't clear current basefee, escalating wouldn't
 * make the tx mine; we'd just throw more ETH at the spike. Modern
 * Ethereum nodes (geth, erigon, reth, nethermind) retain pending txs
 * for hours by default, so the tx stays in mempool and lands once
 * basefee falls back below our cap.
 *
 * If the wait times out before the tx confirms, we surface
 * `receipt_timeout`. The tx may still mine later (the node holds it);
 * the MCP idempotency cache keeps a transport-retry from accidentally
 * triggering a second mint at a different nonce within its window.
 *
 * Anti-rat-race rationale: if every relayer escalates into every spike,
 * each one pays through the spike AND collectively keeps the spike up.
 * Holding our cap is collectively cheaper. Operator who actually needs
 * time-critical settlement (liquidation bots etc.) should fork this.
 */
async function waitForReceipt(hash: Hex): Promise<void> {
  try {
    await publicClient.waitForTransactionReceipt({ hash, timeout: TASK_TIMEOUT_MS });
  } catch (e: any) {
    const msg: string = e?.shortMessage ?? e?.message ?? String(e);
    if (/timed out|timeout/i.test(msg)) {
      throw new RelayerError(
        'receipt_timeout',
        `tx pending past ${TASK_TIMEOUT_MS}ms; node retains it and it may still land later`,
        { txHash: hash, timeoutMs: TASK_TIMEOUT_MS },
      );
    }
    throw e;
  }
}

/**
 * Fail fast if the current baseFee already exceeds our cap — broadcasting
 * would leave the tx stuck (maxFeePerGas < baseFee is underpriced).
 * Returns the current baseFee for logging / preflight accounting.
 */
async function enforceGasCap(): Promise<bigint> {
  const block = await publicClient.getBlock({ blockTag: 'pending' }).catch(() =>
    publicClient.getBlock({ blockTag: 'latest' }),
  );
  const baseFee = block.baseFeePerGas ?? 0n;
  if (baseFee > MAX_FEE_PER_GAS_WEI) {
    throw new RelayerError(
      'gas_too_high',
      `current baseFee ${baseFee} wei exceeds relayer cap ${MAX_FEE_PER_GAS_WEI} wei (${(Number(MAX_FEE_PER_GAS_WEI) / 1e9).toFixed(4)} gwei). retry later or raise RELAYER_MAX_FEE_GWEI.`,
      {
        baseFee: baseFee.toString(),
        cap: MAX_FEE_PER_GAS_WEI.toString(),
        capGwei: Number(MAX_FEE_PER_GAS_WEI) / 1e9,
      },
    );
  }
  return baseFee;
}

async function preflightRelayer(): Promise<void> {
  const [balance] = await Promise.all([
    publicClient.getBalance({ address: relayerAccount.address }),
    enforceGasCap(),
  ]);
  // Budget using the cap, not current gas price — we never pay more than the cap anyway.
  const minFund = MAX_FEE_PER_GAS_WEI * 500_000n; // cover ~2 type-4 txs worth
  if (balance < minFund) {
    throw new RelayerError(
      'insufficient_relayer_balance',
      `Relayer balance ${balance} below threshold ${minFund}`,
      { balance: balance.toString(), required: minFund.toString() },
    );
  }
}

// NOTE: no activate() function. Users self-activate: frontend goes through wallet
// eth_sendTransaction({ authorizationList: [authSelf], to: self, data: sync() }).
// Relayer no longer sends type-4 tx, no need to buffer signatures or guard against
// nonce-drift silent-skip — user's own tx, viem auto-uses nonce+1 for self-auth, drift is impossible.

/**
 * Revoke delegation by submitting a type-4 tx with an authorization pointing to 0x0.
 * Requires the user-signed authorization.
 */
export async function revoke(params: {
  userAddress: Address;
  authorization: SignedAuthorization;
}): Promise<{ txHash: Hex; codeAfter: Hex | undefined }> {
  const ZERO = '0x0000000000000000000000000000000000000000';
  if (params.authorization.address.toLowerCase() !== ZERO) {
    throw new RelayerError(
      'invalid_authorization',
      'Revocation authorization must target address(0)',
      { got: params.authorization.address },
    );
  }

  return queue.submit(
    params.userAddress.toLowerCase(),
    async (nonce) => {
      await preflightRelayer();
      return relayerClient.sendTransaction({
        authorizationList: [params.authorization],
        to: params.userAddress,
        data: '0x',
        value: 0n,
        nonce: Number(nonce),
        gas: TX_GAS_LIMIT_REVOKE,
        ...GAS_CAP,
      });
    },
    async (hash) => {
      await waitForReceipt(hash);
      const receipt = await publicClient.getTransactionReceipt({ hash });
      if (receipt.status !== 'success') {
        throw new RelayerError('tx_failed', 'Revoke tx reverted', { txHash: hash });
      }
      const codeAfter = (await publicClient.getCode({ address: params.userAddress })) ?? undefined;
      return { txHash: hash, codeAfter };
    },
  );
}

/**
 * Trigger 1 mint slot (fixed 10M $SHIT) for an already-delegated user.
 * Fails fast if user is not delegated, cap reached, or user EOA has insufficient ETH for fee.
 */
export async function mint(params: {
  userAddress: Address;
  count?: number; // optional batch count; default 1
}): Promise<{ txHash: Hex; balanceAfter: bigint; mintedSlots: number }> {
  const { userAddress, count = 1 } = params;

  if (count <= 0 || !Number.isInteger(count)) {
    throw new RelayerError('invalid_input', 'count must be a positive integer');
  }

  // Fast-fail local checks before queuing
  const status = await getDelegationStatus(userAddress);
  if (!status.delegated || !status.isOurs) {
    throw new RelayerError(
      'not_delegated',
      status.delegated
        ? `User delegated to ${status.target}, not our MINT_DELEGATE`
        : 'User has not delegated to MINT_DELEGATE; sign an EIP-7702 authorization via the claude.ai OAuth flow (visit /connect) first',
      { status },
    );
  }

  // Check wallet quota + global remaining. immutable caps come from cache, only 2 on-chain reads.
  const [used, totalMints, consts, feeWei, ethBalance] = await Promise.all([
    getMintsOf(userAddress),
    getTotalMints(),
    getTokenConsts(),
    getFeeWei(),
    publicClient.getBalance({ address: userAddress }),
  ]);
  const walletRemaining = consts.maxPerWallet - used;
  const globalRemaining = consts.maxTotalMints - totalMints;

  if (walletRemaining < BigInt(count)) {
    throw new RelayerError('wallet_cap_reached', `wallet has only ${walletRemaining} mints remaining`, {
      used: used.toString(), max: consts.maxPerWallet.toString(), remaining: walletRemaining.toString(),
    });
  }
  if (globalRemaining < BigInt(count)) {
    throw new RelayerError('global_cap_reached', `only ${globalRemaining} mints left globally`, {
      totalMints: totalMints.toString(), max: consts.maxTotalMints.toString(),
    });
  }
  const feeNeeded = feeWei * BigInt(count);
  if (ethBalance < feeNeeded) {
    throw new RelayerError('fee_insufficient', `user EOA needs ${feeNeeded} wei (has ${ethBalance})`, {
      required: feeNeeded.toString(), balance: ethBalance.toString(), feePerMint: feeWei.toString(),
    });
  }

  const data = count === 1
    ? encodeFunctionData({ abi: MINT_DELEGATE_ABI, functionName: 'mint', args: [] })
    : encodeFunctionData({ abi: MINT_DELEGATE_ABI, functionName: 'batchMint', args: [BigInt(count)] });
  const gasLimit = txGasLimitMint(count);

  return queue.submit(
    userAddress.toLowerCase(),
    async (nonce) => {
      await preflightRelayer();
      return relayerClient.sendTransaction({
        to: userAddress,
        data,
        value: 0n,
        nonce: Number(nonce),
        gas: gasLimit,
        ...GAS_CAP,
      });
    },
    async (hash) => {
      await waitForReceipt(hash);
      const receipt = await publicClient.getTransactionReceipt({ hash });
      if (receipt.status !== 'success') {
        throw new RelayerError('tx_failed', 'Mint tx reverted', { txHash: hash });
      }
      const balanceAfter = await getBalance(userAddress);
      return { txHash: hash, balanceAfter, mintedSlots: count };
    },
  );
}
