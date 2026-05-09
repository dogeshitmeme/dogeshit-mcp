/**
 * bun:test preload — runs once before any test module loads.
 *
 * Sole purpose: redirect log.ts category dual-write to a tmp file so unit
 * tests don't pollute the real `.dev/mcp.log`. Specifically, the circular-
 * ref / unserializable-data tests in test-log.test.ts intentionally trip
 * the JSON.stringify fallback (which emits `data: "[object Object]"`) —
 * without this preload those bogus rows would land in production log.
 *
 * Also defaults the env vars config.ts requires at module load, so any
 * test that transitively imports backend/src/config.ts (mcp/server.ts,
 * relayer.ts, etc.) doesn't crash. Anvil's well-known account 0 is the
 * only non-secret here; tests never call out to a real chain.
 */

import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.MCP_LOG_PATH ??= join(
  tmpdir(),
  `bun-test-mcp-${process.pid}-${Date.now()}.log`,
);

process.env.RPC_URL ??= 'http://127.0.0.1:8545';
process.env.TOKEN_ADDRESS ??= '0x0000000000000000000000000000000000000001';
process.env.MINT_DELEGATE_ADDRESS ??= '0x0000000000000000000000000000000000000002';
process.env.RELAYER_PRIVATE_KEY ??=
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
// relayer.ts requires this; tests don't actually send tx, but module load
// runs the env validation. anvil-friendly default for the test env.
process.env.RELAYER_MAX_FEE_GWEI ??= '1';
