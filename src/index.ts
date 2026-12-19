import type { FetchInit } from './body.js';
import { factoryInit, run, type EgressInit } from './client.js';
import type { Policy, UrlInput } from './policy.js';

export { EgressError, type EgressCode } from './errors.js';
export { classifyIp, BLOCKED_RANGES, IANA_REGISTRY_AS_OF, type Classification, type IpPolicy } from './ip.js';
export { auditUrl, checkUrl, POLICY_KEYS, type Audit, type Policy, type UrlInput } from './policy.js';
export type { FetchInit } from './body.js';
export type { DetailedResponse, EgressInit, Hop } from './client.js';

export function safeFetchDetailed(input: UrlInput, init: EgressInit = {}, policy?: Policy) {
  return run(input, { ...init, ...policy }, {});
}

export async function safeFetch(input: UrlInput, init: EgressInit = {}, policy?: Policy) {
  return (await safeFetchDetailed(input, init, policy)).response;
}

export function createSafeFetch(policy: Policy = {}) {
  return async (input: UrlInput, init: FetchInit = {}) =>
    (await run(input, factoryInit(init, policy), {})).response;
}
