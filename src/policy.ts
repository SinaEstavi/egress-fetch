import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { bound, withDeadline } from './deadline.js';
import { EgressError, asError, type EgressCode } from './errors.js';
import { classifier, type IpPolicy } from './ip.js';

export interface Policy extends IpPolicy {
  httpsOnly?: boolean;
  allowDowngrade?: boolean;
  allowPorts?: readonly number[] | 'any';
  allowHosts?: readonly string[];
  denyHosts?: readonly string[];
  family?: 4 | 6;
  timeoutMs?: number;
  headersTimeoutMs?: number;
  maxRedirects?: number;
  sensitiveHeaders?: readonly string[];
  maxRequestBodyBytes?: number;
  maxEncodedBytes?: number;
  maxResponseBytes?: number;
}

// Keep the runtime fence exhaustive when Policy or IpPolicy changes.
export const POLICY_KEYS: ReadonlySet<string> = new Set(Object.keys({
  allowPrivate: true, allowCidrs: true, denyCidrs: true, allowNat64Public: true,
  allowHosts: true, denyHosts: true, allowPorts: true, httpsOnly: true, allowDowngrade: true,
  maxRedirects: true, maxResponseBytes: true, maxEncodedBytes: true, maxRequestBodyBytes: true,
  timeoutMs: true, headersTimeoutMs: true, sensitiveHeaders: true, family: true,
} satisfies Record<keyof Policy, true>));

export interface Address { readonly address: string; readonly family: number }
export type Resolver = (host: string) => readonly Address[] | Promise<readonly Address[]>;
export type Pin = Readonly<{ address: string; family: 4 | 6 }>;
export type UrlInput = string | URL;
export interface Target { url: URL; host: string; port: number; literal: boolean }
export type Audit =
  | { allowed: true; dnsPending: boolean; hostname: string; port: number; pinnedIp?: string }
  | { allowed: false; dnsPending: false; code: EgressCode; range?: string };

export function checkProxy() {
  const env = process.env.NODE_USE_ENV_PROXY;
  const options = process.env.NODE_OPTIONS?.replaceAll('"', '') ?? '';
  if (env === '1' || env?.toLowerCase() === 'true' ||
    /(?:^|\s)--use-env-proxy(?:=|\s|$)/.test(options) ||
    process.execArgv.some(a => a === '--use-env-proxy' || a.startsWith('--use-env-proxy='))) {
    throw new EgressError('EF_PROXY_UNSUPPORTED');
  }
}

function hostKey(host: string) {
  return host.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
}

function patterns(entries: readonly string[] | undefined) {
  if (entries === undefined) return undefined;
  if (!Array.isArray(entries)) throw new EgressError('EF_INVALID_OPTION');
  return Array.from(entries, (entry: string) => {
    if (typeof entry !== 'string') throw new EgressError('EF_INVALID_OPTION');
    const glob = entry.startsWith('*.');
    const value = glob ? entry.slice(2) : entry;
    const key = hostKey(value);
    if (isIP(key) && !glob && !key.includes('%')) {
      const canonical = isIP(key) === 6 ? hostKey(new URL(`http://[${key}]`).hostname) : key;
      return (name: string) => canonical === name;
    }
    if (!value || /[\s*%:/?#@\\\[\]]/.test(value)) {
      throw new EgressError('EF_INVALID_OPTION');
    }
    // Use the same IDNA and numeric IPv4 normalization as the destination URL.
    let suffix: string;
    try { suffix = hostKey(new URL(`http://${value}`).hostname); }
    catch { throw new EgressError('EF_INVALID_OPTION'); }
    if (!validName(suffix) || (glob && isIP(suffix))) throw new EgressError('EF_INVALID_OPTION');
    return (name: string) => glob ? name.endsWith('.' + suffix) && !isIP(name) : name === suffix;
  });
}

function validName(name: string) {
  return name.length <= 253 && name.split('.').every(s => /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/.test(s));
}

export function parseUrl(input: UrlInput, base?: URL) {
  const raw = input instanceof URL ? input.href : input;
  const invalid = new EgressError('EF_INVALID_URL');
  if (typeof raw !== 'string' || !raw || raw.length > 8192 || Buffer.byteLength(raw) > 8192 || raw !== raw.trim() ||
    /[\x00-\x1f\x7f-\x9f\\]/.test(raw)) throw invalid;
  const scheme = /^[a-z][a-z\d+.\-]*:/i.exec(raw)?.[0].toLowerCase();
  if (scheme && scheme !== 'http:' && scheme !== 'https:') throw new EgressError('EF_SCHEME');
  // Reject authority repairs (e.g. http:///host), before WHATWG normalizes them.
  const rest = raw.slice(scheme?.length ?? 0);
  if (scheme || rest.startsWith('//')) {
    if (!rest.startsWith('//')) throw invalid;
    const authority = rest.slice(2).split(/[/?#]/, 1)[0];
    if (!authority || authority.endsWith(':')) throw invalid;
    if (authority.includes('@')) throw new EgressError('EF_USERINFO');
    if (authority.startsWith('[') && authority.includes('%')) throw new EgressError('EF_BLOCKED_IP');
  }
  let url: URL;
  try { url = new URL(raw, base); } catch { throw invalid; }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new EgressError('EF_SCHEME');
  if (url.username || url.password) throw new EgressError('EF_USERINFO');
  if (!url.hostname || Buffer.byteLength(url.href) > 8192) throw invalid;
  url.hash = '';
  return url;
}

export function compilePolicy(opts: Policy) {
  const classify = classifier(opts);
  const ports = opts.allowPorts === undefined ? [80, 443] : opts.allowPorts;
  if (ports !== 'any' && !Array.isArray(ports)) throw new EgressError('EF_INVALID_OPTION');
  const portSet = ports === 'any' ? null : new Set(Array.from(ports, n => bound(n, 1, 65535)));
  const deny = patterns(opts.denyHosts);
  const allow = patterns(opts.allowHosts);
  const { family, httpsOnly, allowDowngrade } = opts;
  if (family !== undefined && family !== 4 && family !== 6) throw new EgressError('EF_INVALID_OPTION');

  function address(ip: string): Pin {
    const result = classify(ip);
    if (!result.allowed) throw new EgressError('EF_BLOCKED_IP', result.range);
    return Object.freeze({ address: result.normalized, family: result.family });
  }

  function target(input: UrlInput, base?: URL): Target {
    checkProxy();
    const url = parseUrl(input, base);
    const https = url.protocol === 'https:';
    if (base?.protocol === 'https:' && !https && allowDowngrade !== true) throw new EgressError('EF_DOWNGRADE');
    if (!https && httpsOnly) throw new EgressError('EF_SCHEME');
    const port = Number(url.port || (https ? 443 : 80));
    if (!port || (portSet && !portSet.has(port))) throw new EgressError('EF_PORT');
    const host = url.hostname.replace(/^\[|\]$/g, '');
    const name = hostKey(host);
    const literal = isIP(host) !== 0;
    if (!literal && !validName(name)) throw new EgressError('EF_INVALID_URL');
    if (name === 'localhost' || name.endsWith('.localhost') || name === 'metadata.google.internal' ||
      deny?.some(matches => matches(name)) || (allow && !allow.some(matches => matches(name)))) {
      throw new EgressError('EF_BLOCKED_HOST');
    }
    if (literal) {
      const pin = address(host);
      if (family && pin.family !== family) throw new EgressError('EF_BLOCKED_IP');
    }
    return { url, port, host, literal };
  }

  async function resolve({ host, literal }: Target, resolver: Resolver = systemLookup): Promise<Pin> {
    if (literal) return address(host);
    try {
      const records = await resolver(host);
      if (!Array.isArray(records) || records.length > 64) throw new EgressError('EF_DNS_FAIL');
      if (!records.length) throw new EgressError('EF_DNS_EMPTY');
      let selected: Pin | undefined;
      for (const record of records) {
        if (record.address?.includes('%')) throw new EgressError('EF_BLOCKED_IP');
        const pin = address(record.address);
        if (pin.family !== record.family) throw new EgressError('EF_DNS_FAIL');
        if (!family || family === pin.family) selected ??= pin;
      }
      if (!selected) throw new EgressError('EF_DNS_FAIL');
      return selected;
    } catch (error) {
      if (error instanceof EgressError && ['EF_DNS_EMPTY', 'EF_BLOCKED_IP'].includes(error.code)) throw error;
      throw new EgressError('EF_DNS_FAIL');
    }
  }
  return { target, resolve };
}

const systemLookup: Resolver = host => lookup(host, { all: true, verbatim: true });

function denied(error: unknown): Audit {
  const { code, range } = asError(error, 'EF_INVALID_OPTION');
  return { allowed: false, dnsPending: false, code, ...(range && { range }) };
}

export function auditUrl(input: UrlInput, opts: Policy = {}): Audit {
  try {
    const { host, port, literal } = compilePolicy(opts).target(input);
    return { allowed: true, hostname: host, port, dnsPending: !literal, ...(literal && { pinnedIp: host }) };
  } catch (error) { return denied(error); }
}

export async function check(input: UrlInput, opts: Policy & { signal?: AbortSignal | null }, resolver?: Resolver): Promise<Audit> {
  try {
    checkProxy();
    const policy = compilePolicy(opts);
    const dest = policy.target(input);
    const pin = await withDeadline(opts.timeoutMs ?? 10000, opts.signal, () => policy.resolve(dest, resolver));
    return { allowed: true, hostname: dest.host, port: dest.port, dnsPending: false, pinnedIp: pin.address };
  } catch (error) { return denied(error); }
}

export function checkUrl(input: UrlInput, opts: Policy & { signal?: AbortSignal } = {}) {
  return check(input, opts);
}
