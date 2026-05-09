/**
 * IPv4 CIDR matching unit tests.
 *
 * inCidr() is the foundation of two security-critical paths:
 *   - rate-limit.ts: byIpUnlessTrusted (skip per-IP limit for trusted infra)
 *   - server.ts:     MCP_ALLOWED_IP_CIDRS gate (403 outside the allowlist)
 *
 * Off-by-one in mask arithmetic would silently let attackers in or
 * silently lock out legitimate traffic. These tests pin the boundary
 * behavior of the most-used CIDR shapes plus the malformed-input
 * contract (return false, never throw).
 */

import { test, expect } from 'bun:test';
import { inCidr } from '../src/cidr.ts';

test('exact match: /32 single IP', () => {
  expect(inCidr('1.2.3.4', '1.2.3.4/32')).toBe(true);
  expect(inCidr('1.2.3.5', '1.2.3.4/32')).toBe(false);
});

test('full IPv4 space: /0 matches every valid IP', () => {
  expect(inCidr('0.0.0.0', '0.0.0.0/0')).toBe(true);
  expect(inCidr('255.255.255.255', '0.0.0.0/0')).toBe(true);
  expect(inCidr('192.168.1.1', '0.0.0.0/0')).toBe(true);
});

test('typical /21 (anthropic outbound 160.79.104.0/21)', () => {
  // /21 → 2048 addresses → 160.79.104.0 .. 160.79.111.255
  expect(inCidr('160.79.104.0', '160.79.104.0/21')).toBe(true);  // first
  expect(inCidr('160.79.106.35', '160.79.104.0/21')).toBe(true); // middle
  expect(inCidr('160.79.111.255', '160.79.104.0/21')).toBe(true);// last in range
  expect(inCidr('160.79.112.0', '160.79.104.0/21')).toBe(false); // next subnet
  expect(inCidr('160.79.103.255', '160.79.104.0/21')).toBe(false);// prev subnet
});

test('/24 subnet boundaries', () => {
  expect(inCidr('10.0.0.0', '10.0.0.0/24')).toBe(true);
  expect(inCidr('10.0.0.255', '10.0.0.0/24')).toBe(true);
  expect(inCidr('10.0.1.0', '10.0.0.0/24')).toBe(false);
});

test('/16 subnet boundaries', () => {
  expect(inCidr('172.16.0.0', '172.16.0.0/16')).toBe(true);
  expect(inCidr('172.16.255.255', '172.16.0.0/16')).toBe(true);
  expect(inCidr('172.17.0.0', '172.16.0.0/16')).toBe(false);
});

test('non-aligned CIDR base: mask is applied (5 → 0)', () => {
  // Some operators write `10.0.0.5/24` meaning "any 10.0.0.x"; the
  // implementation should mask the base before comparing.
  expect(inCidr('10.0.0.0', '10.0.0.5/24')).toBe(true);
  expect(inCidr('10.0.0.42', '10.0.0.5/24')).toBe(true);
  expect(inCidr('10.0.0.255', '10.0.0.5/24')).toBe(true);
});

test('malformed CIDR returns false (never throws)', () => {
  expect(inCidr('1.2.3.4', '1.2.3.4')).toBe(false);     // missing /
  expect(inCidr('1.2.3.4', '1.2.3.4/33')).toBe(false);  // bits > 32
  expect(inCidr('1.2.3.4', '1.2.3.4/-1')).toBe(false);  // negative bits
  expect(inCidr('1.2.3.4', '1.2.3.4/abc')).toBe(false); // non-numeric bits
  expect(inCidr('1.2.3.4', 'garbage/24')).toBe(false);  // bad CIDR base
  expect(inCidr('1.2.3.4', '')).toBe(false);            // empty
});

test('malformed IP returns false', () => {
  expect(inCidr('1.2.3', '1.2.3.0/24')).toBe(false);     // 3 octets
  expect(inCidr('1.2.3.256', '1.2.3.0/24')).toBe(false); // octet > 255
  expect(inCidr('1.2.3.-1', '1.2.3.0/24')).toBe(false);  // negative octet
  expect(inCidr('not-an-ip', '1.2.3.0/24')).toBe(false);
  expect(inCidr('', '1.2.3.0/24')).toBe(false);
});

test('IPv6 inputs return false (cidr.ts is IPv4-only)', () => {
  expect(inCidr('::1', '0.0.0.0/0')).toBe(false);
  expect(inCidr('1.2.3.4', '::1/128')).toBe(false);
});
