import type { IncomingMessage } from 'node:http';
import { Transform, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createBrotliDecompress, createGunzip, createInflate } from 'node:zlib';
import { asError, EgressError } from './errors.js';

export type FetchInit = Pick<RequestInit, 'body' | 'method' | 'headers' | 'signal' | 'redirect'>;
export interface Payload { method: string; headers: Headers; bytes: Buffer | null }

function requestHeaders(input: NonNullable<FetchInit['headers']>) {
  if (input instanceof Headers || (!Array.isArray(input) && Symbol.iterator in input)) return input;
  const entries = Array.isArray(input) ? input :
    Object.entries(input).map(([name, value]): [string, string] => [name, String(value)]);
  const headers = new Headers(entries);
  // Keep commas inside a single value intact. Only join distinct Cookie fields.
  const cookies = entries.filter(([name]) => name.toLowerCase() === 'cookie');
  if (cookies.length > 1) headers.set('cookie', cookies.map(([, value]) => value.trim()).join('; '));
  return headers;
}

export async function prepare(url: URL, init: FetchInit, limit: number, signal: AbortSignal): Promise<Payload> {
  const { body, method, headers } = init;
  if (body != null && typeof body !== 'string' && !(body instanceof Uint8Array) &&
    !(body instanceof ArrayBuffer) && !(body instanceof URLSearchParams) &&
    !(body instanceof Blob) && !(body instanceof FormData)) {
    throw new EgressError('EF_UNSUPPORTED_BODY');
  }
  const size = typeof body === 'string' || body instanceof URLSearchParams ? Buffer.byteLength(String(body)) :
    body instanceof Blob ? body.size : body instanceof ArrayBuffer || body instanceof Uint8Array ? body.byteLength : 0;
  if (size > limit) throw new EgressError('EF_BODY_TOO_LARGE');
  try {
    const request = new Request(url, {
      ...(method !== undefined && { method }), ...(headers !== undefined && { headers: requestHeaders(headers) }),
      ...(body != null && { body }),
    });
    const h = request.headers;
    // Never let caller framing or Expect cause bytes to be written before peer verification.
    for (const name of ['host', 'expect', 'content-length', 'connection', 'transfer-encoding',
      'te', 'trailer', 'upgrade', 'keep-alive', 'proxy-connection']) h.delete(name);
    if (!h.has('accept-encoding')) h.set('accept-encoding', 'gzip, deflate, br');
    const result: Payload = { method: request.method, headers: h, bytes: null };
    if (!request.body) return result;
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    const cancel = () => { void reader.cancel().catch(() => {}); };
    signal.addEventListener('abort', cancel, { once: true });
    try {
      for (;;) {
        const chunk = await reader.read();
        signal.throwIfAborted();
        if (chunk.done) break;
        total += chunk.value.byteLength;
        if (total > limit) {
          cancel();
          throw new EgressError('EF_BODY_TOO_LARGE');
        }
        chunks.push(chunk.value);
      }
      result.bytes = Buffer.concat(chunks, total);
      return result;
    } finally {
      signal.removeEventListener('abort', cancel);
      reader.releaseLock();
    }
  } catch (error) { throw asError(error, 'EF_INVALID_REQUEST'); }
}

function decoder(encoding: string | null) {
  switch (encoding?.trim().toLowerCase()) {
    case 'gzip': case 'x-gzip': return createGunzip();
    case 'deflate': return createInflate();
    case 'br': return createBrotliDecompress();
    default: return null;
  }
}

async function consume(res: IncomingMessage, headers: Headers, encodedLimit: number,
  decodedLimit: number, signal: AbortSignal) {
  const decode = decoder(headers.get('content-encoding'));
  const chunks: Buffer[] = [];
  let encoded = 0;
  let decoded = 0;
  const tooLarge = new EgressError('EF_BODY_TOO_LARGE');
  const count = new Transform({
    transform(chunk: Buffer, _, next) {
      encoded += chunk.length;
      if (encoded > encodedLimit) next(tooLarge);
      else next(null, chunk);
    },
  });
  const collect = new Writable({
    write(chunk: Buffer, _, next) {
      decoded += chunk.length;
      if (decoded > decodedLimit) return next(tooLarge);
      chunks.push(chunk);
      next();
    },
  });
  try {
    if (decode) {
      await pipeline(res, count, decode, collect, { signal });
      headers.delete('content-encoding');
      headers.delete('content-length');
    } else {
      await pipeline(res, count, collect, { signal });
    }
  } catch (error) {
    if (encoded > encodedLimit || decoded > decodedLimit) throw tooLarge;
    throw asError(error, decode ? 'EF_DECODE' : 'EF_NETWORK');
  }
  return Buffer.concat(chunks, decoded);
}

export async function webResponse(res: IncomingMessage, method: string, encoded: number,
  decoded: number, signal: AbortSignal, skipBody: boolean) {
  const status = res.statusCode!;
  const headers = new Headers();
  for (let i = 0; i < res.rawHeaders.length; i += 2) {
    headers.append(res.rawHeaders[i]!, res.rawHeaders[i + 1]!);
  }
  const empty = skipBody || method === 'HEAD' || [101, 204, 205, 304].includes(status);
  if (empty) res.destroy();
  const body = empty ? null : await consume(res, headers, encoded, decoded, signal);
  return new Response(body, { status, headers, statusText: res.statusMessage ?? '' });
}
