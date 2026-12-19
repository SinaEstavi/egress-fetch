import type { FetchInit } from './body.js';
import { factoryInit, run, type TestHooks } from './client.js';
import { check, type Policy, type UrlInput } from './policy.js';

export { pinnedLookup, verifyPeer } from './transport.js';
export type { TestHooks } from './client.js';
export type { Address, Resolver, Pin } from './policy.js';

/** Only test clients may replace DNS or provide a private CA. TLS verification stays on. */
export function createTestClient({ resolver, ca }: TestHooks = {}, policy: Policy = {}) {
  const hooks = { ...(resolver && { resolver }), ...(ca !== undefined && { ca }) };
  const safeFetchDetailed = async (input: UrlInput, init: FetchInit = {}) =>
    run(input, factoryInit(init, policy), hooks);
  return {
    safeFetchDetailed,
    safeFetch: async (input: UrlInput, init?: FetchInit) => (await safeFetchDetailed(input, init)).response,
    checkUrl: async (input: UrlInput, options: { signal?: AbortSignal } = {}) =>
      check(input, factoryInit(options, policy, true), resolver),
  };
}
