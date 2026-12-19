import * as http from 'node:http';
import * as https from 'node:https';
import * as tls from 'node:tls';
import type { LookupFunction } from 'node:net';
import type { Payload } from './body.js';
import { checkProxy, type Pin, type Target } from './policy.js';
import { parseIp } from './ip.js';
import { EgressError } from './errors.js';

export function pinnedLookup(host: string, pin: Pin): LookupFunction {
  const { address, family } = pin;
  return (requested, options, cb) => {
    if (requested !== host) return cb(new EgressError('EF_PIN_MISMATCH'), '');
    if (options?.all) cb(null, [{ address, family }]);
    else cb(null, address, family);
  };
}

export function verifyPeer(remote: string | undefined, pin: Pin) {
  try {
    if (remote && parseIp(remote).normalized === pin.address) return;
  } catch { /* Missing or invalid peer identity is also a mismatch. */ }
  throw new EgressError('EF_PIN_MISMATCH');
}

export function connect(dest: Target, pin: Pin, payload: Payload, signal: AbortSignal,
  headersTimeout: number, testCA?: string | Buffer): Promise<http.IncomingMessage> {
  checkProxy();
  signal.throwIfAborted();
  const { url, host, port, literal } = dest;
  const secure = url.protocol === 'https:';
  const { method, bytes } = payload;
  const headers = Object.fromEntries(payload.headers);
  headers.host = url.host;
  if (bytes) headers['content-length'] = String(bytes.length);

  return new Promise((resolve, reject) => {
    let verified = false;
    const options = {
      protocol: url.protocol, hostname: host, port, method, path: url.pathname + url.search,
      headers, agent: false, family: pin.family, autoSelectFamily: false,
      lookup: pinnedLookup(host, pin), signal, maxHeaderSize: 16_384,
      ...(secure && {
        servername: literal ? undefined : host,
        rejectUnauthorized: true,
        checkServerIdentity: (_: string, cert: tls.PeerCertificate) => tls.checkServerIdentity(host, cert),
        ...(testCA !== undefined && { ca: testCA }),
      }),
    } as const;
    const req = (secure ? https : http).request(options);
    // Retain every Location header within the byte cap, including duplicates.
    req.maxHeadersCount = 0;
    const timer = setTimeout(() => fail(new EgressError('EF_TIMEOUT')), headersTimeout);
    function fail(error: EgressError) {
      clearTimeout(timer);
      reject(error);
      req.destroy();
    }
    req.on('error', error => {
      const code = (error as NodeJS.ErrnoException).code ?? '';
      fail(error instanceof EgressError ? error : new EgressError(
        secure && /CERT|TLS|SSL|ISSUER|SELF_SIGNED/.test(code) ? 'EF_TLS' : 'EF_NETWORK'));
    });
    req.once('socket', socket => {
      socket.once(secure ? 'secureConnect' : 'connect', () => {
        if (req.destroyed || signal.aborted) return;
        try {
          verifyPeer(socket.remoteAddress, pin);
        } catch {
          socket.destroy();
          fail(new EgressError('EF_PIN_MISMATCH'));
          return;
        }
        verified = true;
        req.end(bytes ?? undefined);
      });
    });
    req.once('upgrade', (_, socket) => {
      socket.destroy();
      fail(new EgressError('EF_BAD_STATUS'));
    });
    req.once('response', res => {
      clearTimeout(timer);
      if (!verified || !res.statusCode || res.statusCode < 200 || res.statusCode > 599) {
        res.destroy();
        fail(new EgressError(verified ? 'EF_BAD_STATUS' : 'EF_PIN_MISMATCH'));
        return;
      }
      resolve(res);
    });
  });
}
