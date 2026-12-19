import { X509Certificate, createPrivateKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { once } from 'node:events';
import * as http from 'node:http';
import * as https from 'node:https';
import type { Policy } from './policy.js';
import { createTestClient } from './testing.js';

export const loopback = { address: '127.0.0.1', family: 4 } as const;
export const testPolicy = { allowCidrs: ['127.0.0.1/32'], allowPorts: 'any' } as const;

async function listen(server: http.Server | https.Server) {
  server.listen(0, loopback.address);
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Expected TCP listener');
  return address.port;
}

// Public, intentionally trivial test identity (P-256 scalar 1). Never trust it
// outside this loopback fixture. No private credentials are packaged.
export async function startLoopback(handler: http.RequestListener) {
  const ca = readFileSync(new URL('../fixtures/loopback.pem', import.meta.url));
  const publicJwk = new X509Certificate(ca).publicKey.export({ format: 'jwk' });
  const dummy = Buffer.alloc(32);
  dummy[31] = 1;
  const key = createPrivateKey({
    format: 'jwk', key: { ...publicJwk, d: dummy.toString('base64url') },
  }).export({ format: 'pem', type: 'pkcs8' });
  const plain = http.createServer(handler);
  const secure = https.createServer({ cert: ca, key }, handler);
  function close() {
    for (const server of [plain, secure]) {
      server.closeAllConnections();
      if (server.listening) server.close();
    }
  }
  try {
    const port = await listen(plain);
    const tlsPort = await listen(secure);
    const hosts: string[] = [];
    const withPolicy = (policy: Policy) => createTestClient({ ca, resolver: host => {
      hosts.push(host);
      return [host === 'blocked.test' ? { address: '10.0.0.1', family: 4 } : loopback];
    } }, { ...testPolicy, ...policy });
    return { ...withPolicy({}), withPolicy, hosts, port, tlsPort, ca, close,
      a: `http://a.test:${port}`, b: `http://b.test:${port}`, tls: `https://a.test:${tlsPort}` };
  } catch (error) {
    close();
    throw error;
  }
}
