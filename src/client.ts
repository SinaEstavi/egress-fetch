import type { IncomingMessage } from 'node:http';
import { prepare, webResponse, type FetchInit, type Payload } from './body.js';
import { bound, withDeadline } from './deadline.js';
import { asError, EgressError } from './errors.js';
import { checkProxy, compilePolicy, parseUrl, type Policy, type Resolver, type UrlInput } from './policy.js';
import { connect } from './transport.js';

export type EgressInit = FetchInit & Policy;
export interface Hop { url: string; method: string; status: number; pinnedIp: string }
export interface DetailedResponse {
  response: Response;
  finalUrl: string;
  redirects: number;
  hops: Hop[];
  pinnedIps: string[];
}
export interface TestHooks { resolver?: Resolver; ca?: string | Buffer }
const defaultBytes = 10 * 1024 * 1024;
const redirectStatuses = new Set([301, 302, 303, 307, 308]);

function location(res: IncomingMessage) {
  const values = res.headersDistinct.location;
  if (values?.length !== 1 || !values[0]) throw new EgressError('EF_REDIRECT');
  return values[0];
}

function updatePayload(payload: Payload, status: number, crossOrigin: boolean, sensitive: string[]) {
  const { method, headers } = payload;
  if (crossOrigin) {
    for (const name of sensitive) headers.delete(name);
  }
  if ((status === 303 && method !== 'HEAD') || ((status === 301 || status === 302) && method === 'POST')) {
    payload.method = 'GET';
    payload.bytes = null;
    for (const name of [...headers.keys()]) {
      if (name.startsWith('content-')) headers.delete(name);
    }
  }
}

export async function run(input: UrlInput, init: EgressInit, hooks: TestHooks): Promise<DetailedResponse> {
  checkProxy();
  const { redirect = 'follow', sensitiveHeaders = [] } = init;
  if (!['follow', 'manual', 'error'].includes(redirect) || !Array.isArray(sensitiveHeaders) ||
    !sensitiveHeaders.every(s => typeof s === 'string' && /^[!#$%&'*+.^_`|~a-zA-Z0-9-]+$/.test(s))) {
    throw new EgressError('EF_INVALID_OPTION');
  }
  const sensitive = ['authorization', 'cookie', 'proxy-authorization', ...sensitiveHeaders];
  const policy = compilePolicy(init);
  const redirects = bound(init.maxRedirects ?? 5);
  const requestLimit = bound(init.maxRequestBodyBytes ?? defaultBytes);
  const encoded = bound(init.maxEncodedBytes ?? defaultBytes);
  const decoded = bound(init.maxResponseBytes ?? defaultBytes);
  const headersTimeout = bound(init.headersTimeoutMs ?? 5000, 1);
  const hops: Hop[] = [];
  return withDeadline(init.timeoutMs ?? 10000, init.signal, async signal => {
    let dest = policy.target(input);
    const payload = await prepare(dest.url, init, requestLimit, signal);
    for (;;) {
      signal.throwIfAborted();
      const pin = await policy.resolve(dest, hooks.resolver);
      signal.throwIfAborted();
      const res = await connect(dest, pin, payload, signal, headersTimeout, hooks.ca)
        .catch(error => { throw asError(error, 'EF_NETWORK'); });
      try {
        const status = res.statusCode!;
        const { url } = dest;
        hops.push({ url: url.href, method: payload.method, status, pinnedIp: pin.address });
        const redirecting = redirectStatuses.has(status);
        if (redirecting) {
          res.destroy();
          if (redirect === 'error') throw new EgressError('EF_REDIRECT');
          const next = location(res);
          if (redirect === 'manual') {
            parseUrl(next, url);
          } else {
            if (hops.length > redirects) throw new EgressError('EF_TOO_MANY_REDIRECTS');
            dest = policy.target(next, url);
            updatePayload(payload, status, url.origin !== dest.url.origin, sensitive);
            continue;
          }
        }
        const response = await webResponse(res, payload.method, encoded, decoded, signal, redirecting);
        return { response, finalUrl: url.href, redirects: hops.length - 1, hops,
          pinnedIps: hops.map(hop => hop.pinnedIp) };
      } catch (error) {
        res.destroy();
        throw asError(error, 'EF_NETWORK');
      }
    }
  });
}
