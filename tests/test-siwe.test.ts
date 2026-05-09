/**
 * SIWE verifier unit tests — proves verifySiwe binds a signature to the
 * specific (wallet, domain, chainId, nonce) tuple and rejects any
 * mutation. The old impl didn't check chainId; this suite would catch
 * that regression.
 */

import { test, expect, beforeAll } from 'bun:test';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { createWalletClient, http, type Address } from 'viem';
import { anvil } from 'viem/chains';

const DOMAIN = 'eip7702.test';
const CHAIN_ID = 31337;
const URI = 'https://eip7702.test/authorize';

let buildSiweMessage: typeof import('../src/oauth/siwe.ts').buildSiweMessage;
let verifySiwe: typeof import('../src/oauth/siwe.ts').verifySiwe;

beforeAll(async () => {
  const mod = await import('../src/oauth/siwe.ts');
  buildSiweMessage = mod.buildSiweMessage;
  verifySiwe = mod.verifySiwe;
});

type Ctx = {
  account: ReturnType<typeof privateKeyToAccount>;
  address: Address;
  nonce: string;
  message: string;
  signature: `0x${string}`;
};

async function makeSignedSiwe(overrides: {
  domain?: string;
  chainId?: number;
  nonce?: string;
  address?: Address;
} = {}): Promise<Ctx> {
  const account = privateKeyToAccount(generatePrivateKey());
  const wc = createWalletClient({ account, chain: anvil, transport: http() });
  const nonce = overrides.nonce ?? 'nonce-' + Math.random().toString(36).slice(2, 10);
  const address = overrides.address ?? account.address;
  const message = buildSiweMessage({
    domain: overrides.domain ?? DOMAIN,
    address,
    uri: URI,
    chainId: overrides.chainId ?? CHAIN_ID,
    nonce,
  });
  const signature = await wc.signMessage({ message });
  return { account, address: account.address, nonce, message, signature };
}

test('happy path: fresh signed SIWE verifies', async () => {
  const ctx = await makeSignedSiwe();
  const ok = await verifySiwe({
    message: ctx.message,
    signature: ctx.signature,
    expected: { address: ctx.address, nonce: ctx.nonce, domain: DOMAIN, chainId: CHAIN_ID },
  });
  expect(ok).toBe(true);
});

test('wrong domain rejected', async () => {
  const ctx = await makeSignedSiwe();
  const ok = await verifySiwe({
    message: ctx.message,
    signature: ctx.signature,
    expected: { address: ctx.address, nonce: ctx.nonce, domain: 'evil.phishing', chainId: CHAIN_ID },
  });
  expect(ok).toBe(false);
});

test('wrong nonce rejected', async () => {
  const ctx = await makeSignedSiwe();
  const ok = await verifySiwe({
    message: ctx.message,
    signature: ctx.signature,
    expected: {
      address: ctx.address,
      nonce: 'some-other-nonce',
      domain: DOMAIN,
      chainId: CHAIN_ID,
    },
  });
  expect(ok).toBe(false);
});

test('wrong chainId rejected (message built for chain 1, verified against 31337)', async () => {
  const ctx = await makeSignedSiwe({ chainId: 1 });
  const ok = await verifySiwe({
    message: ctx.message,
    signature: ctx.signature,
    expected: { address: ctx.address, nonce: ctx.nonce, domain: DOMAIN, chainId: 31337 },
  });
  expect(ok).toBe(false);
});

test('cross-chain replay: same sig on wrong chain rejected', async () => {
  // User signs a SIWE on mainnet (chainId=1). Attacker captures it and tries
  // to use on our Sepolia (chainId=11155111). Must not verify.
  const ctx = await makeSignedSiwe({ chainId: 1 });
  const ok = await verifySiwe({
    message: ctx.message,
    signature: ctx.signature,
    expected: { address: ctx.address, nonce: ctx.nonce, domain: DOMAIN, chainId: 11155111 },
  });
  expect(ok).toBe(false);
});

test('address in expected does not match signer of message', async () => {
  const ctx = await makeSignedSiwe();
  // Attacker swaps the expected address to a victim's address. viem's
  // verifyMessage recovers the true signer (= ctx.account) and compares
  // to expected.address — mismatch → false.
  const victim = '0x0000000000000000000000000000000000000bad' as Address;
  const ok = await verifySiwe({
    message: ctx.message,
    signature: ctx.signature,
    expected: { address: victim, nonce: ctx.nonce, domain: DOMAIN, chainId: CHAIN_ID },
  });
  expect(ok).toBe(false);
});

test('tampered message (domain changed after signing) rejected', async () => {
  const ctx = await makeSignedSiwe();
  // Attacker tries to swap domain in the plain-text message while reusing sig.
  const tampered = ctx.message.replace(DOMAIN, 'evil.phishing');
  const ok = await verifySiwe({
    message: tampered,
    signature: ctx.signature,
    expected: { address: ctx.address, nonce: ctx.nonce, domain: 'evil.phishing', chainId: CHAIN_ID },
  });
  // Sig recovery would fail because the tampered message differs from the
  // signed bytes; verifyMessage returns false.
  expect(ok).toBe(false);
});

test('truncated message rejected', async () => {
  const ctx = await makeSignedSiwe();
  const ok = await verifySiwe({
    message: ctx.message.slice(0, 20),
    signature: ctx.signature,
    expected: { address: ctx.address, nonce: ctx.nonce, domain: DOMAIN, chainId: CHAIN_ID },
  });
  expect(ok).toBe(false);
});
