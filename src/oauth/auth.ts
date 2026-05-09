import { isAddress, type Address } from 'viem';
import { verifyAccessToken } from './jwks.ts';

export type AuthedCaller = { wallet: Address };

export class AuthError extends Error {
  constructor(
    public code: 'missing_bearer' | 'invalid_bearer' | 'expired',
    message: string,
  ) {
    super(message);
  }
}

const DEV_MODE = process.env.MCP_DEV_AUTH === '1';

/**
 * Extract caller wallet from Authorization header.
 *
 * DEV mode (`MCP_DEV_AUTH=1`): bearer can be a raw 0x-address — used only by
 * local `integration/mcp.ts` before OAuth is wired in the test harness.
 *
 * Otherwise: bearer must be a JWT signed by our AS with `typ=at+jwt`, `iss`
 * matching AS base URL, `aud` matching the MCP resource, and unexpired.
 * The caller wallet is read from the `wallet` claim (alias `sub`).
 */
export async function verifyBearer(
  authHeader: string | undefined,
  expected: { issuer: string; audience: string },
): Promise<AuthedCaller> {
  if (!authHeader) throw new AuthError('missing_bearer', 'Authorization header required');
  const m = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!m) throw new AuthError('invalid_bearer', 'expected "Bearer <token>"');
  const token = m[1]!.trim();

  if (DEV_MODE && isAddress(token)) {
    return { wallet: token as Address };
  }

  try {
    const payload = await verifyAccessToken(token, expected);
    const wallet = (payload.wallet ?? payload.sub) as string;
    if (!isAddress(wallet)) throw new AuthError('invalid_bearer', 'JWT missing wallet claim');
    return { wallet: wallet as Address };
  } catch (e) {
    if (e instanceof AuthError) throw e;
    throw new AuthError('invalid_bearer', e instanceof Error ? e.message : 'verify failed');
  }
}

export function wwwAuthenticateHeader(resourceUrl: string): string {
  return `Bearer realm="MCP", resource_metadata="${resourceUrl}/.well-known/oauth-protected-resource"`;
}
