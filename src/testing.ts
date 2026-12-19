import { run, type EgressInit, type TestHooks } from './client.js';
import { check, type Policy, type UrlInput } from './policy.js';

export { pinnedLookup, verifyPeer } from './transport.js';
export type { TestHooks } from './client.js';
export type { Address, Resolver, Pin } from './policy.js';

/** Only test clients may replace DNS or provide a private CA. TLS verification stays on. */
export function createTestClient({ resolver, ca }: TestHooks = {}, policy: Policy = {}) {
  const hooks = { ...(resolver && { resolver }), ...(ca !== undefined && { ca }) };
  const safeFetchDetailed = (input: UrlInput, init: EgressInit = {}) =>
    run(input, { ...init, ...policy }, hooks);
  return {
    safeFetchDetailed,
    safeFetch: async (input: UrlInput, init?: EgressInit) => (await safeFetchDetailed(input, init)).response,
    checkUrl: (input: UrlInput, options: Policy & { signal?: AbortSignal } = {}) =>
      check(input, { ...options, ...policy }, resolver),
  };
}
