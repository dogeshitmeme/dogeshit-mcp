import { formatEther } from 'viem';
import { config } from '../config.ts';
import {
  getDelegationStatus,
  getBalance,
  getTotalSupply,
  getMaxSupply,
} from '../relayer.ts';
import type { AuthedCaller } from '../oauth/auth.ts';

export const RESOURCES = [
  {
    uri: 'eip7702://token',
    name: 'Token info',
    description: 'Global ERC20 info (totalSupply, MAX_SUPPLY, MINT_DELEGATE).',
    mimeType: 'application/json',
  },
  {
    uri: 'eip7702://my-balance',
    name: 'My balance',
    description: 'Authenticated caller ERC20 balance.',
    mimeType: 'application/json',
  },
  {
    uri: 'eip7702://my-authorization',
    name: 'My 7702 authorization status',
    description: 'Whether caller has delegated to MINT_DELEGATE.',
    mimeType: 'application/json',
  },
] as const;

export async function readResource(
  uri: string,
  caller: AuthedCaller,
): Promise<{ contents: { uri: string; mimeType: string; text: string }[] }> {
  const json = (data: unknown) => ({
    contents: [
      {
        uri,
        mimeType: 'application/json',
        text: JSON.stringify(data),
      },
    ],
  });

  if (uri === 'eip7702://token') {
    const [total, max] = await Promise.all([getTotalSupply(), getMaxSupply()]);
    return json({
      token: config.token,
      mint_delegate: config.mintDelegate,
      total_supply: total.toString(),
      max_supply: max.toString(),
      remaining: (max > 0n ? max - total : 0n).toString(),
    });
  }

  if (uri === 'eip7702://my-balance') {
    const bal = await getBalance(caller.wallet);
    return json({
      wallet: caller.wallet,
      balance: bal.toString(),
      balance_formatted: formatEther(bal),
    });
  }

  if (uri === 'eip7702://my-authorization') {
    const status = await getDelegationStatus(caller.wallet);
    return json({
      wallet: caller.wallet,
      delegated: status.delegated,
      delegated_to: status.target,
      is_ours: status.isOurs,
    });
  }

  throw new Error(`unknown resource: ${uri}`);
}
