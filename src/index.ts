import { run, type EgressInit } from './client.js';
import type { Policy, UrlInput } from './policy.js';

export { EgressError, type EgressCode } from './errors.js';
export { classifyIp, BLOCKED_RANGES, IANA_REGISTRY_AS_OF, type Classification, type IpPolicy } from './ip.js';
export { auditUrl, checkUrl, type Audit, type Policy, type UrlInput } from './policy.js';
export type { DetailedResponse, EgressInit, Hop } from './client.js';

export function safeFetchDetailed(input: UrlInput, init: EgressInit = {}, policy?: Policy) {
  return run(input, { ...init, ...policy }, {});
}

export async function safeFetch(input: UrlInput, init: EgressInit = {}, policy?: Policy) {
  return (await safeFetchDetailed(input, init, policy)).response;
}

export function createSafeFetch(policy: Policy = {}) {
  return (input: UrlInput, init: EgressInit = {}) => safeFetch(input, init, policy);
}
