import { verifyMessage, type Address } from 'viem';

/**
 * Minimal SIWE-compatible message builder (EIP-4361 shape).
 * Full SIWE parsing is overkill for MVP; we just check nonce + domain + address on verify.
 */
export function buildSiweMessage(params: {
  domain: string;
  address: Address;
  uri: string;
  version?: string;
  chainId: number;
  nonce: string;
  issuedAt?: string;
  statement?: string;
}): string {
  const issuedAt = params.issuedAt ?? new Date().toISOString();
  const statement = params.statement ?? 'Sign in to EIP-7702 Mint Console';
  return [
    `${params.domain} wants you to sign in with your Ethereum account:`,
    params.address,
    '',
    statement,
    '',
    `URI: ${params.uri}`,
    `Version: ${params.version ?? '1'}`,
    `Chain ID: ${params.chainId}`,
    `Nonce: ${params.nonce}`,
    `Issued At: ${issuedAt}`,
  ].join('\n');
}

export async function verifySiwe(params: {
  message: string;
  signature: `0x${string}`;
  expected: { address: Address; nonce: string; domain: string; chainId: number };
}): Promise<boolean> {
  const { message, signature, expected } = params;

  // Pin every field that binds the signature to OUR backend. Without the
  // chainId check, a signature captured on mainnet could be replayed on
  // Sepolia (same wallet, same domain string if the attacker controls DNS),
  // or vice versa. Domain + chainId together make the signature portable
  // only to this exact AS instance.
  if (!message.includes(expected.address)) return false;
  if (!message.includes(`Nonce: ${expected.nonce}`)) return false;
  if (!message.includes(`Chain ID: ${expected.chainId}`)) return false;
  if (!message.startsWith(`${expected.domain} wants you to sign in`)) return false;

  return verifyMessage({
    address: expected.address,
    message,
    signature,
  });
}
