/**
 * MCP tool definitions for THIS project (Dogeshit / $SHIT).
 *
 * This file IS the project-specific configuration layer — fork operators
 * replace these definitions with their own tools. The framework (dispatch,
 * ToolDef contract, response wrapping, bigint coercion) lives in
 * `./tool-runtime.ts` and should not need to change.
 *
 * ─── How to add or replace a tool ───────────────────────────────────────────
 * Only this file changes. mcp/server.ts dispatches via the bound `callTool`
 * exported below; listTools() exposes the new tool to claude.ai automatically.
 *
 *   1. Define a `const myTool: ToolDef = { ... }` next to the others.
 *   2. Add it to the TOOLS array at the bottom (order = listing order).
 *
 * ToolDef contract (see ./tool-runtime.ts for the type):
 *   - name           snake_case; what claude.ai sees in tools/list
 *   - description    written for the LLM; influences when claude.ai calls it
 *   - inputSchema    JSON Schema (advisory — clients may ignore; validate in handler)
 *   - outputSchema   JSON Schema (recommended; list every always-returned
 *                    key in `required` — MCP clients use this to know which
 *                    fields they can rely on, and missing-but-always-present
 *                    fields trigger defensive guards in the client that
 *                    look like bugs)
 *   - annotations    behavior hints: readOnlyHint, destructiveHint,
 *                    idempotentHint, openWorldHint
 *   - handler(args, caller) → Promise<unknown>
 *
 * What dispatch already does for you (don't duplicate):
 *   - JWT verified, `caller.wallet` is a checksummed Address (oauth/auth.ts)
 *   - IP allowlist gate passed if MCP_ALLOWED_IP_CIDRS is set (server.ts)
 *   - Per-IP rate limit (skipped for trusted infra) and per-wallet rate
 *     limit (always applied) both passed (rate-limit.ts + mcp/server.ts)
 *   - Exceptions are caught and serialized as JSON-RPC errors
 *   - bigint return values are coerced to strings
 *   - `_`-prefixed return fields are stripped before sending to client
 *   - One audit log line is written per call (mcp/server.ts:259)
 *
 * Conventions enforced by review:
 *   - Validate inputs at the top of `handler` — inputSchema is advisory.
 *     Throw `new RelayerError('invalid_input', ...)` on bad input.
 *   - Throw `RelayerError`, not raw `Error`. Raw errors leak stack/internal
 *     paths to the MCP response.
 *   - For chain READS, use `publicClient` from config.ts (gets free
 *     batching). For chain WRITES, go through relayer.ts — never call
 *     walletClient directly, or you bypass the PipelineQueue and concurrent
 *     calls will collide on nonce.
 *   - Mark `annotations.destructiveHint = true` if the tool changes on-chain
 *     state. claude.ai uses this to decide on confirmation UX.
 *
 * Minimal example:
 *
 *   const chainHeight: ToolDef = {
 *     name: 'chain_height',
 *     description: 'Current block number on the connected chain.',
 *     inputSchema: { type: 'object', properties: {} },
 *     outputSchema: {
 *       type: 'object',
 *       properties: {
 *         chain: { type: 'string' },
 *         block_number: { type: 'string' },
 *         timestamp: { type: 'integer' },
 *       },
 *       required: ['chain', 'block_number', 'timestamp'],
 *     },
 *     annotations: {
 *       title: 'Chain height',
 *       readOnlyHint: true,
 *       destructiveHint: false,
 *       idempotentHint: false,
 *     },
 *     async handler() {
 *       const block = await publicClient.getBlock();
 *       return {
 *         chain: config.chain.name,
 *         block_number: block.number.toString(),
 *         timestamp: Number(block.timestamp),
 *       };
 *     },
 *   };
 *   // then: TOOLS = [..., chainHeight]
 *
 * Testing: `callTool(name, args, { wallet })` is a pure function (modulo
 * sqlite + chain reads); unit tests don't need an HTTP server. See
 * tests/test-mcp-audit.test.ts for how the dispatcher is exercised.
 * ────────────────────────────────────────────────────────────────────────────
 */

import { formatEther, isAddress, type Address } from 'viem';
import {
  getDelegationStatus,
  getBalance,
  getTotalSupply,
  getTokenConsts,
  getTotalMints,
  getMintsOf,
  getFeeWei,
  mint,
} from '../relayer.ts';
import { config } from '../config.ts';
import { RelayerError } from '../errors.ts';
import { log } from '../log.ts';
import { createCallTool, createListTools, type ToolDef } from './tool-runtime.ts';
import { createIdempotencyCache } from './idempotency.ts';

// 60s window dedupes the typical MCP-client retry burst (seconds to ~30s
// after a transport timeout). Both successes and failures are cached: a
// `receipt_timeout` failure doesn't tell us whether the tx eventually
// landed, so re-submitting blindly would risk a double mint. The user
// pays the same fee/gets the same tokens either way; the retry is just
// the client re-asking for the same answer.
type MintResult = {
  tx_hash: `0x${string}`;
  minted_slots: number;
  minted_tokens: string;
  balance: string;
  balance_formatted: string;
  combined_activation: boolean;
};
const mintCache = createIdempotencyCache<MintResult>(60_000);

// ─── token_mint ────────────────────────────────────────────────────────────
const tokenMint: ToolDef = {
  name: 'token_mint',
  description:
    'Mint N slots (each slot = 10,000,000 $SHIT) to the caller wallet. Wallet has a lifetime cap of 10 slots. ' +
    'Each slot charges 0.00111 ETH deducted from caller EOA. ' +
    'Default count is 1 (mint 10M $SHIT = one slot). Ask the user if they want more before passing count > 1. ' +
    'First call for a fresh user automatically combines EIP-7702 activation with the mint ' +
    '(requires user to have signed the auth at /connect first). For already-activated wallets it just mints.',
  inputSchema: {
    type: 'object',
    properties: {
      count: {
        type: 'integer',
        minimum: 1,
        maximum: 10,
        default: 1,
        description:
          'Number of 10M slots to mint in this tx. Defaults to 1. User can request up to 10 (wallet lifetime cap).',
      },
    },
  },
  outputSchema: {
    type: 'object',
    properties: {
      tx_hash: { type: 'string', description: 'Transaction hash on-chain' },
      minted_slots: { type: 'integer', description: 'Number of 10M slots minted in this call' },
      minted_tokens: { type: 'string', description: 'Tokens minted (decimal string, 10M × slots)' },
      balance: { type: 'string', description: 'New $SHIT balance in wei (decimal string)' },
      balance_formatted: { type: 'string', description: 'New $SHIT balance as human-readable number' },
      combined_activation: {
        type: 'boolean',
        description: 'True if this tx also applied the EIP-7702 delegation (first-mint path)',
      },
    },
    required: [
      'tx_hash',
      'minted_slots',
      'minted_tokens',
      'balance',
      'balance_formatted',
      'combined_activation',
    ],
  },
  annotations: {
    title: 'Mint SHIT',
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
  },
  async handler(args: { count?: unknown } | undefined, caller) {
    // inputSchema declares count ∈ [1, 10]; clients may ignore it, so
    // enforce here to avoid burning relayer gas on invalid requests.
    const raw = args?.count;
    const count = raw === undefined ? 1 : typeof raw === 'number' ? raw : Number.NaN;
    if (!Number.isInteger(count) || count < 1 || count > 10) {
      throw new RelayerError(
        'invalid_input',
        'count must be an integer in [1, 10]',
        { got: raw ?? null },
      );
    }

    // Validation re-runs every call (NOT cached). A user who activates
    // mid-retry-window must see fresh status, not a stale "not_delegated"
    // from a prior failed attempt.
    const status = await getDelegationStatus(caller.wallet);
    if (status.delegated && !status.isOurs) {
      throw new RelayerError(
        'delegated_elsewhere',
        `Your wallet is delegated to ${status.target}, not our MintDelegate. Revoke it on the web app (/revoke) before minting.`,
        { wallet: caller.wallet, current: status.target, expected: config.mintDelegate },
      );
    }
    if (!status.isOurs) {
      // Not delegated. With the user-self-submit model the user must complete
      // activation (a type-4 self-tx via their wallet) before token_mint
      // works — relayer no longer auto-activates from a stashed authorization.
      throw new RelayerError(
        'not_delegated',
        'Visit /oauth/authorize on the web app to activate your delegation (one self-signed type-4 tx, ~30k gas). Once your EOA code points to the MintDelegate, retry token_mint.',
        { wallet: caller.wallet, mintDelegate: config.mintDelegate },
      );
    }

    // Idempotency: dedupe the mutating mint() call only. Same wallet +
    // same count within 60s → same Promise (fresh or cached). This prevents
    // an MCP-client transport retry from triggering a second on-chain mint.
    const key = `mint:${caller.wallet.toLowerCase()}:${count}`;
    const { promise, cached } = mintCache.dedupe(key, async () => {
      const result = await mint({ userAddress: caller.wallet, count });
      return {
        tx_hash: result.txHash,
        minted_slots: result.mintedSlots,
        minted_tokens: (BigInt(result.mintedSlots) * 10_000_000n).toString(),
        balance: result.balanceAfter.toString(),
        balance_formatted: formatEther(result.balanceAfter),
        combined_activation: false,
      };
    });
    if (cached) log.info('mcp', 'token_mint dedupe hit', { wallet: caller.wallet, count });
    return promise;
  },
};

// ─── mint_quota_get ────────────────────────────────────────────────────────
const mintQuotaGet: ToolDef = {
  name: 'mint_quota_get',
  description:
    "Read caller's mint quota (slots used / remaining) and global mint progress (totalMints / 21,000).",
  inputSchema: { type: 'object', properties: {} },
  outputSchema: {
    type: 'object',
    properties: {
      wallet: {
        type: 'object',
        properties: {
          used: { type: 'integer' },
          max: { type: 'integer' },
          remaining: { type: 'integer' },
        },
        required: ['used', 'max', 'remaining'],
      },
      global: {
        type: 'object',
        properties: {
          total_mints: { type: 'integer' },
          max_total_mints: { type: 'integer' },
          remaining: { type: 'integer' },
        },
        required: ['total_mints', 'max_total_mints', 'remaining'],
      },
      mint_amount_per_slot: { type: 'string' },
      mint_amount_per_slot_formatted: { type: 'string' },
    },
    required: ['wallet', 'global'],
  },
  annotations: {
    title: 'Mint quota',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
  },
  async handler(_args, caller) {
    const [used, totalMints, consts] = await Promise.all([
      getMintsOf(caller.wallet),
      getTotalMints(),
      getTokenConsts(),
    ]);
    return {
      wallet: {
        used: Number(used),
        max: Number(consts.maxPerWallet),
        remaining: Number(consts.maxPerWallet - used),
      },
      global: {
        total_mints: Number(totalMints),
        max_total_mints: Number(consts.maxTotalMints),
        remaining: Number(consts.maxTotalMints - totalMints),
      },
      mint_amount_per_slot: consts.mintAmount.toString(),
      mint_amount_per_slot_formatted: formatEther(consts.mintAmount),
    };
  },
};

// ─── token_balance ─────────────────────────────────────────────────────────
const tokenBalance: ToolDef = {
  name: 'token_balance',
  description: 'Read $SHIT balance for an address (or caller if omitted).',
  inputSchema: {
    type: 'object',
    properties: {
      address: { type: 'string', description: 'Address to query (defaults to caller)' },
    },
  },
  outputSchema: {
    type: 'object',
    properties: {
      address: { type: 'string' },
      balance: { type: 'string', description: 'Balance in wei (decimal string)' },
      balance_formatted: { type: 'string', description: 'Human-readable balance' },
    },
    required: ['address', 'balance', 'balance_formatted'],
  },
  annotations: {
    title: 'Read balance',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
  },
  async handler({ address }: { address?: string }, caller) {
    if (address !== undefined && !isAddress(address)) {
      throw new RelayerError('invalid_input', 'invalid address');
    }
    const target = (address ?? caller.wallet) as Address;
    const bal = await getBalance(target);
    return {
      address: target,
      balance: bal.toString(),
      balance_formatted: formatEther(bal),
    };
  },
};

// ─── token_info ────────────────────────────────────────────────────────────
const tokenInfo: ToolDef = {
  name: 'token_info',
  description: 'Global $SHIT (Dogeshit) info: total supply, max supply (420.69B), MINT_DELEGATE address.',
  inputSchema: { type: 'object', properties: {} },
  outputSchema: {
    type: 'object',
    properties: {
      token: { type: 'string' },
      mint_delegate: { type: 'string' },
      total_supply: { type: 'string' },
      total_supply_formatted: { type: 'string' },
      max_supply: { type: 'string' },
      max_supply_formatted: { type: 'string' },
      mint_amount_per_slot: { type: 'string' },
      mint_amount_per_slot_formatted: { type: 'string' },
      max_total_mints: { type: 'integer' },
      max_per_wallet: { type: 'integer' },
      total_mints: { type: 'integer' },
      mints_remaining: { type: 'integer' },
      fee_wei: { type: 'string' },
      fee_eth: { type: 'string' },
    },
    required: ['token', 'mint_delegate', 'total_supply', 'max_supply'],
  },
  annotations: {
    title: 'Token info',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
  },
  async handler() {
    const [total, totalMints, consts, feeWei] = await Promise.all([
      getTotalSupply(), getTotalMints(), getTokenConsts(), getFeeWei(),
    ]);
    return {
      token: config.token,
      mint_delegate: config.mintDelegate,
      total_supply: total.toString(),
      total_supply_formatted: formatEther(total),
      max_supply: consts.maxSupply.toString(),
      max_supply_formatted: formatEther(consts.maxSupply),
      mint_amount_per_slot: consts.mintAmount.toString(),
      mint_amount_per_slot_formatted: formatEther(consts.mintAmount),
      max_total_mints: Number(consts.maxTotalMints),
      max_per_wallet: Number(consts.maxPerWallet),
      total_mints: Number(totalMints),
      mints_remaining: Number(consts.maxTotalMints - totalMints),
      fee_wei: feeWei.toString(),
      fee_eth: formatEther(feeWei),
    };
  },
};

// ─── authorization_status ──────────────────────────────────────────────────
const authStatus: ToolDef = {
  name: 'authorization_status',
  description:
    'Check whether the caller has delegated their EOA to our MINT_DELEGATE via EIP-7702. If not, the user must visit the web app to sign an authorization before token_mint will work.',
  inputSchema: { type: 'object', properties: {} },
  outputSchema: {
    type: 'object',
    properties: {
      wallet: { type: 'string' },
      delegated: {
        type: 'boolean',
        description: 'True if on-chain EOA code IS the EIP-7702 designator (any target).',
      },
      delegated_to: { type: ['string', 'null'] },
      is_ours: {
        type: 'boolean',
        description: 'True iff delegated to OUR MintDelegate. Single source of truth for "can mint right now".',
      },
      ready_to_mint: {
        type: 'boolean',
        description:
          'Authoritative signal — equal to is_ours. When true, call token_mint directly. When false, the user must complete activation on the web app (one self-signed type-4 tx, ~30k gas).',
      },
      mint_delegate: { type: 'string' },
      action_required: {
        type: 'string',
        description: 'The single next step. Always populated.',
      },
    },
    required: ['wallet', 'delegated', 'is_ours', 'ready_to_mint', 'action_required'],
  },
  annotations: {
    title: 'Authorization status',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
  },
  async handler(_args, caller) {
    const status = await getDelegationStatus(caller.wallet);
    let action_required: string;
    if (status.isOurs) {
      action_required = 'Already activated. Call token_mint directly to mint $SHIT.';
    } else if (status.delegated) {
      action_required =
        'Wallet delegated to a different contract. User must visit /revoke to clear delegation before minting.';
    } else {
      action_required =
        'User must visit /oauth/authorize on the web app and submit a self-signed type-4 tx to activate delegation. Once on-chain EOA code matches the MintDelegate designator, retry token_mint.';
    }
    return {
      wallet: caller.wallet,
      delegated: status.delegated,
      delegated_to: status.target,
      is_ours: status.isOurs,
      ready_to_mint: status.isOurs,
      mint_delegate: config.mintDelegate,
      action_required,
    };
  },
};

// ─── Registration ──────────────────────────────────────────────────────────
// The single array of tools this server exposes. Order = listing order
// claude.ai sees in tools/list. Append new tools to the end so existing
// clients don't see surprise reordering.
export const TOOLS: readonly ToolDef[] = [
  tokenMint,
  mintQuotaGet,
  tokenBalance,
  tokenInfo,
  authStatus,
];

// Bind the framework dispatcher + lister to our TOOLS array. The runtime
// itself knows nothing about which tools exist — these closures are how
// the project layer wires its tools into the framework. Re-exported so
// mcp/server.ts can keep its single import surface (`from './tools.ts'`).
export const callTool = createCallTool(TOOLS);
export const listTools = createListTools(TOOLS);
export type { ToolDef, ToolAnnotations } from './tool-runtime.ts';
