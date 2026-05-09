/**
 * Environment-driven config + viem clients + on-chain ABIs.
 *
 * ─── How to extend ──────────────────────────────────────────────────────────
 * Three things live here. Each has a stable extension recipe.
 *
 * 1. ADD A NEW ENV VAR
 *    Required (no default → must be set or process crashes at boot):
 *      myVal: req('MY_ENV')                 // string
 *      myAddr: reqAddr('MY_ADDR_ENV')       // EIP-55 normalized Address
 *    Optional (with default):
 *      myNum: Number(process.env.MY_NUM ?? 42)
 *      myFlag: process.env.MY_FLAG === '1'
 *    Add the field to the `config` object below.
 *    THEN: add a matching entry to .env.example with a one-paragraph
 *    description. The .env.example IS the user-facing spec; an env var
 *    that isn't documented there doesn't exist as far as operators know.
 *
 * 2. ADD A NEW ABI
 *    Append a `const MY_ABI = [...] as const;` (the `as const` is what
 *    gives viem its argument/return type inference — without it readContract
 *    returns `unknown`). Consume from any module via:
 *      import { publicClient, MY_ABI } from '../config.ts';
 *      const out = await publicClient.readContract({
 *        address: someAddr, abi: MY_ABI, functionName: 'foo',
 *      });
 *
 * 3. ADD A NEW VIEM CLIENT
 *    Default: reuse `publicClient` (reads) and `relayerClient` (writes).
 *    Make a new client only when one of these differs:
 *      - different chain         (multi-chain backend)
 *      - different RPC URL       (e.g. archive node for one feature)
 *      - different batch policy  (latency-sensitive single read)
 *      - different signer        (different wallet account)
 *    Mirror the existing pattern: createPublicClient / createWalletClient
 *    with explicit transport. Keep the `batch.wait: 50` rationale in mind
 *    (see comment above publicClient) — do not reduce without measuring.
 *
 * ─── Conventions enforced ───────────────────────────────────────────────────
 *   - All required env reads happen at module load → fail-fast at boot,
 *     never mid-request. `req()` throws synchronously; the import chain
 *     surfaces it before Bun.serve binds the port.
 *   - Address values go through `reqAddr()` so case mistakes in .env are
 *     normalized to EIP-55 here, not deferred to a viem call site that
 *     would reject with a less obvious error.
 *   - Private keys cast `as Hex` (don't `as Address`) — viem types differ.
 *   - CHAIN env is whitelisted (mainnet | sepolia | anvil); adding a new
 *     chain means importing it from `viem/chains` and extending the ternary.
 *   - This file does NOT read non-config concerns (rate-limit knobs,
 *     OAuth TTLs, log paths). Those live next to the module that uses
 *     them, read directly from process.env there. Centralizing every
 *     env into this file would couple unrelated subsystems.
 * ────────────────────────────────────────────────────────────────────────────
 */

import {
  createPublicClient,
  createWalletClient,
  fallback,
  getAddress,
  http,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { anvil, mainnet, sepolia } from 'viem/chains';

function req(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing env: ${name}`);
  return v;
}

// Normalize to EIP-55 checksum at load time so downstream viem calls
// don't reject on a hand-typed lowercase / wrong-case address in .env.
function reqAddr(name: string): Address {
  return getAddress(req(name));
}

const chainName = (process.env.CHAIN ?? 'anvil').toLowerCase();
const chain =
  chainName === 'mainnet' ? mainnet
  : chainName === 'sepolia' ? sepolia
  : chainName === 'anvil' ? anvil
  : (() => { throw new Error(`Unsupported CHAIN=${chainName} (expect mainnet | sepolia | anvil)`); })();

// RPC_URL accepts a single URL or a comma-separated list. Multiple URLs
// activate viem's fallback transport: the second URL is tried only if the
// first throws. Same pattern for both publicClient (reads) and relayerClient
// (writes), so a flaky primary doesn't single-handedly tank the backend.
const rpcUrls = req('RPC_URL').split(',').map((s) => s.trim()).filter(Boolean);
if (rpcUrls.length === 0) throw new Error('RPC_URL must have at least one URL');

export const config = {
  chain,
  rpcUrls,
  token: reqAddr('TOKEN_ADDRESS'),
  mintDelegate: reqAddr('MINT_DELEGATE_ADDRESS'),
  relayerPk: req('RELAYER_PRIVATE_KEY') as Hex,
  port: Number(process.env.PORT ?? 42069),                   // backend HTTP server
};

export const relayerAccount = privateKeyToAccount(config.relayerPk);

// `batch.wait: 50` collapses concurrent JSON-RPC calls (e.g. an MCP request
// that fans out to read totalMints + balanceOf + quota in Promise.all) into
// one HTTP body. Read-only path; no impact on relayer write tx
// (sendTransaction isn't batched). 50ms is well under our slowest chain
// block time (12s mainnet) so latency is imperceptible.
function makeTransport(opts: { batch: boolean }) {
  const ts = rpcUrls.map((u) => http(u, opts.batch ? { batch: { wait: 50 } } : undefined));
  return ts.length === 1 ? ts[0]! : fallback(ts);
}

export const publicClient = createPublicClient({
  chain: config.chain,
  transport: makeTransport({ batch: true }),
});

export const relayerClient = createWalletClient({
  account: relayerAccount,
  chain: config.chain,
  transport: makeTransport({ batch: false }),
});

export const MINT_DELEGATE_ABI = [
  { name: 'mint', type: 'function', stateMutability: 'nonpayable', inputs: [], outputs: [] },
  {
    name: 'batchMint', type: 'function', stateMutability: 'nonpayable',
    inputs: [{ name: 'count', type: 'uint256' }], outputs: [],
  },
  { name: 'sync', type: 'function', stateMutability: 'nonpayable', inputs: [], outputs: [] },
  { name: 'FEE_WEI', type: 'function', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint256' }] },
] as const;

export const TOKEN_ABI = [
  { name: 'balanceOf', type: 'function', stateMutability: 'view',
    inputs: [{ name: 'a', type: 'address' }], outputs: [{ type: 'uint256' }] },
  { name: 'totalSupply', type: 'function', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint256' }] },
  { name: 'totalMints', type: 'function', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint256' }] },
  { name: 'mintsOf', type: 'function', stateMutability: 'view',
    inputs: [{ name: 'a', type: 'address' }], outputs: [{ type: 'uint256' }] },
  { name: 'remaining', type: 'function', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint256' }] },
  { name: 'quota', type: 'function', stateMutability: 'view',
    inputs: [{ name: 'a', type: 'address' }], outputs: [{ type: 'uint256' }] },
  { name: 'MAX_TOTAL_MINTS', type: 'function', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint256' }] },
  { name: 'MAX_PER_WALLET', type: 'function', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint256' }] },
  { name: 'MINT_AMOUNT', type: 'function', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint256' }] },
  { name: 'LP_RESERVE', type: 'function', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint256' }] },
  { name: 'TEAM_AMOUNT', type: 'function', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint256' }] },
  { name: 'MINT_DELEGATE', type: 'function', stateMutability: 'view', inputs: [], outputs: [{ type: 'address' }] },
] as const;
