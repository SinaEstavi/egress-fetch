import { isIPv4, isIPv6 } from 'node:net';
import { EgressError } from './errors.js';

export const IANA_REGISTRY_AS_OF = '2026-12-19';
export interface IpPolicy {
  allowPrivate?: boolean;
  allowNat64Public?: boolean;
  allowCidrs?: readonly string[];
  denyCidrs?: readonly string[];
}
export interface Classification {
  allowed: boolean;
  family: 4 | 6;
  normalized: string;
  range: string;
  embeddedV4?: string;
}

const ranges = [
  ['0.0.0.0/8', 'unspecified'],
  ['10.0.0.0/8', 'rfc1918'],
  ['100.64.0.0/10', 'cgnat'],
  ['127.0.0.0/8', 'loopback'],
  ['168.63.129.16/32', 'azure-platform'],
  ['169.254.0.0/16', 'link-local-metadata'],
  ['172.16.0.0/12', 'rfc1918'],
  ['192.0.0.0/24', 'ietf-protocol'],
  ['192.0.2.0/24', 'doc-test-net-1'],
  ['192.31.196.0/24', 'as112-v4'],
  ['192.52.193.0/24', 'amt'],
  ['192.88.99.0/24', '6to4-relay-anycast'],
  ['192.168.0.0/16', 'rfc1918'],
  ['192.175.48.0/24', 'direct-delegation-as112'],
  ['198.18.0.0/15', 'benchmarking'],
  ['198.51.100.0/24', 'doc-test-net-2'],
  ['203.0.113.0/24', 'doc-test-net-3'],
  ['224.0.0.0/4', 'multicast'],
  ['240.0.0.0/4', 'reserved-future'],
  ['::/128', 'unspecified-v6'],
  ['::1/128', 'loopback-v6'],
  ['::/96', 'ipv4-compatible'],
  ['::ffff:0:0/96', 'ipv4-mapped'],
  ['64:ff9b::/96', 'nat64'],
  ['64:ff9b:1::/48', 'nat64-local'],
  ['100::/64', 'discard-only'],
  ['2001::/23', 'ietf-protocol'],
  ['2001:db8::/32', 'doc-v6'],
  ['2002::/16', '6to4'],
  ['2620:4f:8000::/48', 'direct-delegation-as112-v6'],
  ['3ffe::/16', '6bone-deprecated'],
  ['3fff::/20', 'doc-v6-rfc9637'],
  ['5f00::/16', 'srv6'],
  ['fc00::/7', 'ula'],
  ['fe80::/10', 'link-local-v6'],
  ['fec0::/10', 'site-local-deprecated'],
  ['ff00::/8', 'multicast-v6'],
] as const;

export const BLOCKED_RANGES = Object.freeze(
  ranges.map(([cidr, range]) => Object.freeze({ cidr, range })),
);

interface Ip { family: 4 | 6; normalized: string; bits: bigint }

export function parseIp(ip: string): Ip {
  if (typeof ip !== 'string' || ip.length > 45 || ip.includes('%')) {
    throw new EgressError('EF_INVALID_IP');
  }
  if (isIPv4(ip)) {
    const bits = ip.split('.').reduce((n, byte) => (n << 8n) | BigInt(byte), 0n);
    return { family: 4, normalized: ip, bits };
  }
  if (!isIPv6(ip)) throw new EgressError('EF_INVALID_IP');
  // WHATWG serializes dotted suffixes as hex and canonicalizes zero compression.
  const normalized = new URL(`http://[${ip}]/`).hostname.slice(1, -1);
  const [left, right] = normalized.split('::');
  const high = left ? left.split(':') : [];
  const low = right ? right.split(':') : [];
  const words = [...high, ...Array<string>(8 - high.length - low.length).fill('0'), ...low];
  const bits = words.reduce((n, word) => (n << 16n) | BigInt('0x' + word), 0n);
  return { family: 6, normalized, bits };
}

function subnet(cidr: string) {
  const [address, width, extra] = typeof cidr === 'string' ? cidr.split('/') : [];
  if (!address || !width || extra !== undefined || !/^(0|[1-9]\d{0,2})$/.test(width)) {
    throw new EgressError('EF_INVALID_OPTION');
  }
  const net = parseIp(address);
  const shift = BigInt((net.family === 4 ? 32 : 128) - Number(width));
  if (shift < 0n) throw new EgressError('EF_INVALID_OPTION');
  const prefix = net.bits >> shift;
  return (ip: Ip) => ip.family === net.family && ip.bits >> shift === prefix;
}

const special = ranges.map(([cidr, range]) => ({ matches: subnet(cidr), range }));
const unicast = subnet('2000::/3');

function label(ip: Ip): string {
  return special.find(rule => rule.matches(ip))?.range ??
    (ip.family === 6 && !unicast(ip) ? 'outside-global-unicast' : 'public');
}

function rules(list: readonly string[] | undefined) {
  if (list === undefined) return [];
  if (!Array.isArray(list)) throw new EgressError('EF_INVALID_OPTION');
  return Array.from(list, subnet);
}

export function classifier(opts: IpPolicy = {}) {
  const deny = rules(opts.denyCidrs);
  const allow = rules(opts.allowCidrs);
  const privateAllowed = opts.allowPrivate === true;
  const nat64Allowed = opts.allowNat64Public === true;
  return (input: string): Classification => {
    const ip = parseIp(input);
    const { family, normalized } = ip;
    let range = label(ip);
    let allowed = range === 'public' || (privateAllowed && ['rfc1918', 'ula'].includes(range));
    let embeddedV4: string | undefined;
    let denied = deny.some(matches => matches(ip));
    if (range === 'ipv4-mapped' || range === 'nat64') {
      embeddedV4 = [24n, 16n, 8n, 0n].map(shift => (ip.bits >> shift) & 255n).join('.');
      const v4 = parseIp(embeddedV4);
      const nested = label(v4);
      denied ||= deny.some(matches => matches(v4));
      allowed = range === 'nat64' && nat64Allowed && nested === 'public';
      range += ':' + nested;
    }
    allowed = !denied && (allowed || allow.some(matches => matches(ip)));
    return { allowed, family, normalized, range, ...(embeddedV4 && { embeddedV4 }) };
  };
}

export function classifyIp(ip: string, opts?: IpPolicy): Classification {
  return classifier(opts)(ip);
}
