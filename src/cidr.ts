/**
 * IPv4 CIDR matching. Used by:
 *   - rate-limit.ts (byIpUnlessTrusted — skip rate limit for trusted infra)
 *   - server.ts    (MCP_ALLOWED_IP_CIDRS gate on /mcp, /register, /token)
 *
 * IPv6 not supported. claude.ai's outbound is IPv4-only as of 2026-05;
 * if that changes, extend ipv6ToBig + inCidr to handle 128-bit prefixes.
 */

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    const v = Number(p);
    if (!Number.isInteger(v) || v < 0 || v > 255) return null;
    n = (n * 256 + v) >>> 0;
  }
  return n >>> 0;
}

export function inCidr(ip: string, cidr: string): boolean {
  const slash = cidr.indexOf('/');
  if (slash < 0) return false;
  const base = ipv4ToInt(cidr.slice(0, slash));
  const bits = Number(cidr.slice(slash + 1));
  const a = ipv4ToInt(ip);
  if (base == null || a == null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  if (bits === 0) return true;
  const mask = ((0xffffffff << (32 - bits)) >>> 0);
  return ((a & mask) >>> 0) === ((base & mask) >>> 0);
}
