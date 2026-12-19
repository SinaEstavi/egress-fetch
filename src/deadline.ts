import { EgressError } from './errors.js';

export function bound(value: number, min = 0, max = 2_147_483_647) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new EgressError('EF_INVALID_OPTION');
  }
  return value;
}

// AbortSignal.timeout is unref'ed. Keep the operation alive even if a custom
// resolver never settles and no other I/O is outstanding.
export async function withDeadline<T>(
  timeoutMs: number, user: AbortSignal | null | undefined, task: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const timeout = AbortSignal.timeout(bound(timeoutMs, 1));
  const backup = new AbortController();
  const signal = AbortSignal.any([...(user ? [user] : []), timeout, backup.signal]);
  const expires = performance.now() + timeoutMs;
  const failure = () => new EgressError(user?.aborted && signal.reason === user.reason
    ? 'EF_ABORTED' : 'EF_TIMEOUT');
  if (signal.aborted) throw failure();
  let cancel!: () => void;
  const aborted = new Promise<never>((_, reject) => { cancel = () => reject(failure()); });
  const timer = setTimeout(() => backup.abort(), timeoutMs);
  signal.addEventListener('abort', cancel, { once: true });
  try {
    const result = await Promise.race([task(signal), aborted]);
    if (signal.aborted || performance.now() >= expires) throw failure();
    return result;
  } finally {
    clearTimeout(timer);
    signal.removeEventListener('abort', cancel);
  }
}
