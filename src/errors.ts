export type EgressCode =
  | 'EF_INVALID_URL' | 'EF_INVALID_IP' | 'EF_INVALID_OPTION' | 'EF_USERINFO'
  | 'EF_SCHEME' | 'EF_PORT' | 'EF_BLOCKED_HOST' | 'EF_BLOCKED_IP'
  | 'EF_PROXY_UNSUPPORTED' | 'EF_DNS_EMPTY' | 'EF_DNS_FAIL' | 'EF_PIN_MISMATCH'
  | 'EF_REDIRECT' | 'EF_TOO_MANY_REDIRECTS' | 'EF_DOWNGRADE' | 'EF_TIMEOUT'
  | 'EF_ABORTED' | 'EF_UNSUPPORTED_BODY' | 'EF_BODY_TOO_LARGE' | 'EF_BAD_STATUS'
  | 'EF_TLS' | 'EF_NETWORK' | 'EF_INVALID_REQUEST' | 'EF_DECODE';

export class EgressError extends Error {
  override name = 'EgressError';
  constructor(readonly code: EgressCode, readonly range?: string) {
    super(code === 'EF_UNSUPPORTED_BODY' ? 'EF_UNSUPPORTED_BODY (use a replayable body, streams are unsupported)' :
      range ? `${code} (${range})` : code);
  }
}

export function asError(error: unknown, fallback: EgressCode): EgressError {
  return error instanceof EgressError ? error : new EgressError(fallback);
}
