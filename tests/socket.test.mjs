import test from 'node:test';
import assert from 'node:assert/strict';
import { Agent } from 'node:http';
import { gzipSync, deflateSync, deflateRawSync, brotliCompressSync } from 'node:zlib';
import { safeFetch } from 'egress-fetch';
import { createTestClient } from 'egress-fetch/testing';
import { startLoopback, loopback, testPolicy } from '../dist/loopback.js';

const paired = process.env.EGRESS_FETCH_TEST_TRANSPORT === 'socketpair';
if (paired) await import('./socketpair.mjs');

test(paired ? 'HTTP and TLS socket-pair integration' : 'HTTP and TLS loopback integration', async t => {
  const received = [];
  const data = Buffer.from('A'.repeat(128 * 1024));
  const encoders = { gzip: gzipSync, 'x-gzip': gzipSync, deflate: deflateSync, br: brotliCompressSync };
  const lab = await startLoopback(async (req, res) => {
    const body = [];
    for await (const chunk of req) body.push(chunk);
    const item = { method: req.method, headers: req.headers, body: Buffer.concat(body).toString(),
      sni: req.socket.servername, url: req.url, peer: req.socket.remoteAddress };
    received.push(item);
    const route = req.url.slice(1);
    const redirect = (url, status = 302) => {
      res.writeHead(status, { location: url });
      res.flushHeaders();
      res.write('response never ends');
    };
    if (encoders[route]) {
      res.writeHead(200, { 'content-encoding': route });
      res.end(encoders[route](data));
      return;
    }
    switch (route) {
      case '301': case '302': case '303': case '307': case '308': return redirect('/echo', +route);
      case 'cross': return redirect(lab.b + '/echo');
      case 'return': return redirect(lab.b + '/back');
      case 'back': return redirect(lab.a + '/echo');
      case 'blocked': return redirect('http://blocked.test/');
      case 'literal': return redirect('http://127.0.0.2/');
      case 'scheme': return redirect('data:text/plain,example');
      case 'port': return redirect('http://a.test:23/');
      case 'down': return redirect(lab.a + '/echo');
      case 'cycle': return redirect('/cycle');
      case 'missing': return res.writeHead(302).end();
      case 'duplicate': return res.writeHead(301, ['Location', '/echo', 'Location', '/back']).end();
      case 'invalid': return redirect('http://[invalid');
      case 'upgrade': return res.writeHead(101, { connection: 'Upgrade', upgrade: 'test' }).end();
      case 'out': return res.writeHead(600).end();
      case '204': case '205': case '304': return res.writeHead(+route).end();
      case 'cookies': return res.writeHead(200, { 'Set-Cookie': ['a=1', 'b=2'] }).end('cookies');
      case 'delay': return;
      case 'drip': {
        const timer = setInterval(() => res.write('x'), 8);
        res.on('close', () => clearInterval(timer));
        return;
      }
      case 'bad-encoding': return res.writeHead(200, { 'content-encoding': 'gzip' }).end('broken');
      case 'stacked': return res.writeHead(200, { 'content-encoding': 'gzip, br' }).end('wire');
      case 'raw': return res.writeHead(200, { 'content-encoding': 'deflate' }).end(deflateRawSync(data));
      case 'unknown': return res.writeHead(200, { 'content-encoding': 'custom' }).end('wire');
      case 'plain': return res.end(data);
      default: res.end(JSON.stringify(item));
    }
  });
  t.after(() => lab.close());
  const { a, b, tls, safeFetch: get, safeFetchDetailed: detailed, ca } = lab;
  const headers = { authorization: 'a', cookie: 'b', 'proxy-authorization': 'c', 'X-Api': 'd', 'X-Other': 'e' };
  const credentials = { headers };
  const protectedClient = lab.withPolicy({ sensitiveHeaders: ['X-API'] });

  await t.test('DNS pinning, peer, URL-derived Host, request framing and path', async () => {
    let calls = 0;
    const client = createTestClient({ resolver: () =>
      ++calls === 1 ? [loopback] : [{ address: '127.0.0.2', family: 4 }] }, testPolicy);
    const r = await client.safeFetchDetailed(a + '/echo?x=1#fragment', { method: 'POST', body: 'hello',
      headers: { Host: 'invalid.test', 'content-length': '999', 'transfer-encoding': 'chunked', expect: '100-continue' } });
    const msg = await r.response.json();
    assert.equal(calls, 1);
    assert.equal(msg.peer, '127.0.0.1');
    assert.equal(msg.headers.host, new URL(a).host);
    assert.equal(msg.headers['content-length'], '5');
    assert.equal(msg.headers['transfer-encoding'], undefined);
    assert.equal(msg.headers.expect, undefined);
    assert.equal(msg.headers['accept-encoding'], 'gzip, deflate, br');
    assert.equal(msg.url, '/echo?x=1');
    assert.equal(msg.body, 'hello');
    assert.deepEqual(r.pinnedIps, ['127.0.0.1']);
    assert.equal(r.finalUrl, a + '/echo?x=1');
    assert.equal(r.redirects, 0);
    assert.equal(r.hops[0].status, 200);
    await assert.rejects(client.safeFetch(a), { code: 'EF_BLOCKED_IP' });
    assert.equal(calls, 2);
  });

  await t.test('peer mismatch destroys the socket before any HTTP bytes are written', async t => {
    const original = Agent.prototype.createConnection;
    let socket;
    t.mock.method(Agent.prototype, 'createConnection', function (...args) {
      socket = original.apply(this, args);
      Object.defineProperty(socket, 'remoteAddress', { value: '127.0.0.2' });
      return socket;
    });
    await assert.rejects(get(a, { method: 'POST', body: 'payload', headers: { Expect: '100-continue' } }),
      { code: 'EF_PIN_MISMATCH' });
    assert(socket.destroyed);
    assert.equal(socket.bytesWritten, 0);
  });

  await t.test('TLS validates SNI and identity even when a private certificate is trusted', async () => {
    assert.equal((await (await get(tls)).json()).sni, 'a.test');
    const before = received.length;
    await assert.rejects(get(tls.replace('a.test', 'b.test')), { code: 'EF_TLS' });
    const literal = tls.replace('a.test', '127.0.0.1');
    assert.equal((await get(literal)).status, 200);
    await assert.rejects(safeFetch(literal, { ...testPolicy, ca, rejectUnauthorized: false }), { code: 'EF_TLS' });
    assert.equal(received.length, before + 1);
  });

  await t.test('every redirect rechecks the entire DNS snapshot, including on the original host', async () => {
    let calls = 0;
    const client = createTestClient({ resolver: () => ++calls === 1 ? [loopback] :
      [loopback, { address: '::1', family: 6 }] }, testPolicy);
    await assert.rejects(client.safeFetch(a + '/302'), { code: 'EF_BLOCKED_IP' });
    assert.equal(calls, 2);
    for (const path of ['/blocked','/literal']) await assert.rejects(get(a + path), { code: 'EF_BLOCKED_IP' });
    await assert.rejects(get(a + '/scheme'), { code: 'EF_SCHEME' });
    await assert.rejects(lab.withPolicy({ denyHosts: ['b.test'] }).safeFetch(a + '/cross'), { code: 'EF_BLOCKED_HOST' });
    const client2 = createTestClient({ resolver: () => [loopback] },
      { allowPorts: [lab.port], allowCidrs: testPolicy.allowCidrs });
    await assert.rejects(client2.safeFetch(a + '/port'), { code: 'EF_PORT' });
  });

  await t.test('loop cap, manual, error, invalid Location, upgrade and invalid status', async () => {
    const start = received.length;
    await assert.rejects(lab.withPolicy({ maxRedirects: 2 }).safeFetch(a + '/cycle'), { code: 'EF_TOO_MANY_REDIRECTS' });
    assert.equal(received.length - start, 3);
    const manual = await get(a + '/302', { redirect: 'manual' });
    assert.equal(manual.status, 302);
    assert.equal(manual.body, null);
    assert.equal(manual.headers.get('location'), '/echo');
    await assert.rejects(get(a + '/302', { redirect: 'error' }), { code: 'EF_REDIRECT' });
    for (const path of ['/duplicate','/missing']) await assert.rejects(get(a + path), { code: 'EF_REDIRECT' });
    await assert.rejects(get(a + '/invalid', { redirect: 'manual' }), { code: 'EF_INVALID_URL' });
    await assert.rejects(get(a + '/invalid'), { code: 'EF_INVALID_URL' });
    for (const path of ['/upgrade','/out']) await assert.rejects(get(a + path), { code: 'EF_BAD_STATUS' });
  });

  await t.test('downgrade is denied by default and opt-in strips credentials', async () => {
    await assert.rejects(get(tls + '/down'), { code: 'EF_DOWNGRADE' });
    const r = await lab.withPolicy({ allowDowngrade: true }).safeFetch(tls + '/down', credentials);
    assert.equal((await r.json()).headers.authorization, undefined);
  });

  await t.test('same origin keeps secrets, cross-origin strips them permanently', async () => {
    const same = await (await protectedClient.safeFetch(a + '/302', credentials)).json();
    for (const [name, value] of Object.entries(headers)) assert.equal(same.headers[name.toLowerCase()], value);
    for (const path of ['/cross', '/return']) {
      const info = await protectedClient.safeFetchDetailed(a + path, credentials);
      assert.equal(info.redirects, path === '/return' ? 2 : 1);
      assert.equal(info.finalUrl, (path === '/return' ? a : b) + '/echo');
      assert.equal(info.hops.length, info.redirects + 1);
      const msg = await info.response.json();
      for (const key of ['authorization','cookie','proxy-authorization','x-api']) assert.equal(msg.headers[key], undefined);
      assert.equal(msg.headers['x-other'], 'e');
    }
  });

  await t.test('duplicate request cookies use a semicolon and stay stripped on origin change', async () => {
    for (const headers of [[['Cookie', 'a=1'], ['cookie', 'b=2']], { Cookie: 'a=1', cookie: 'b=2' }]) {
      assert.equal((await (await get(a + '/302', { headers })).json()).headers.cookie, 'a=1; b=2');
      assert.equal((await (await get(a + '/cross', { headers })).json()).headers.cookie, undefined);
    }
  });

  await t.test('method and content headers change only for 301/302 POST and 303 non-HEAD', async () => {
    for (const status of [301,302,303,307,308]) {
      for (const method of ['POST', 'PUT']) {
        const msg = await (await get(a + '/' + status, { method, body: 'abc', headers: { 'content-language': 'en' } })).json();
        const drop = status === 303 || (status < 303 && method === 'POST');
        assert.equal(msg.method, drop ? 'GET' : method);
        assert.equal(msg.body, drop ? '' : 'abc');
        assert.equal(msg.headers['content-language'], drop ? undefined : 'en');
        assert.equal(msg.headers['content-length'], drop ? undefined : '3');
        if (drop) assert.equal(msg.headers['content-type'], undefined);
      }
    }
    assert.equal((await detailed(a + '/303', { method: 'HEAD' })).hops[1].method, 'HEAD');
  });

  await t.test('Web Request body types round-trip and multipart boundaries agree', async () => {
    const bytes = new Uint8Array([65,66]);
    for (const body of ['AB', bytes, bytes.buffer, new Blob([bytes])]) {
      const msg = await (await get(a, { method: 'POST', body })).json();
      assert.equal(msg.body, 'AB');
    }
    const params = new URLSearchParams({ x: 'a b' });
    assert.equal((await (await get(a, { method: 'POST', body: params })).json()).body, 'x=a+b');
    const form = new FormData();
    form.set('x','value');
    const msg = await (await get(a, { method: 'POST', body: form })).json();
    const boundary = msg.headers['content-type'].split('boundary=')[1];
    assert(boundary && msg.body.startsWith('--' + boundary));
    assert.match(msg.body, /name="x"\r\n\r\nvalue/);
  });

  await t.test('gzip, x-gzip, deflate, br, unknown and invalid encoding', async () => {
    for (const encoding of Object.keys(encoders)) {
      const res = await lab.withPolicy({ maxResponseBytes: data.length }).safeFetch(a + '/' + encoding);
      assert.equal(res.headers.get('content-encoding'), null);
      assert.equal(res.headers.get('content-length'), null);
      assert.deepEqual(Buffer.from(await res.arrayBuffer()), data);
    }
    const raw = await get(a + '/unknown');
    assert.equal(raw.headers.get('content-encoding'), 'custom');
    assert.equal(await raw.text(), 'wire');
    const stacked = await get(a + '/stacked');
    assert.equal(stacked.headers.get('content-encoding'), 'gzip, br');
    assert.equal(await stacked.text(), 'wire');
    await assert.rejects(get(a + '/raw'), { code: 'EF_DECODE' });
    await assert.rejects(get(a + '/bad-encoding'), { code: 'EF_DECODE' });
  });

  await t.test('wire and decoded limits apply independently and abort on overflow', async () => {
    await assert.rejects(lab.withPolicy({ maxEncodedBytes: data.length - 1 }).safeFetch(a + '/plain'), { code: 'EF_BODY_TOO_LARGE' });
    await assert.rejects(lab.withPolicy({ maxEncodedBytes: 8 }).safeFetch(a + '/gzip'), { code: 'EF_BODY_TOO_LARGE' });
    for (const key of Object.keys(encoders)) {
      await assert.rejects(lab.withPolicy({ maxResponseBytes: 1024 }).safeFetch(a + '/' + key), { code: 'EF_BODY_TOO_LARGE' });
    }
  });

  await t.test('a single deadline spans DNS on both sides of a redirect', async () => {
    let calls = 0;
    const client = createTestClient({ resolver: async () => {
      calls++;
      await new Promise(resolve => setTimeout(resolve, 80));
      return [loopback];
    } }, { ...testPolicy, timeoutMs: 135 });
    await assert.rejects(client.safeFetch(a + '/302'), { code: 'EF_TIMEOUT' });
    assert.equal(calls, 2);
  });

  await t.test('headers timer, streaming deadline and user cancellation', async () => {
    await assert.rejects(lab.withPolicy({ headersTimeoutMs: 50 }).safeFetch(a + '/delay'), { code: 'EF_TIMEOUT' });
    await assert.rejects(lab.withPolicy({ timeoutMs: 70 }).safeFetch(a + '/drip'), { code: 'EF_TIMEOUT' });
    await assert.rejects(get(a + '/drip', { signal: AbortSignal.timeout(70) }), { code: 'EF_ABORTED' });
  });

  await t.test('null-body HTTP statuses, HEAD and separate Set-Cookie fields', async () => {
    for (const status of [204,205,304]) {
      const r = await get(a + '/' + status);
      assert.equal(r.status, status);
      assert.equal(r.body, null);
    }
    assert.equal((await get(a, { method: 'HEAD' })).body, null);
    assert.deepEqual((await get(a + '/cookies')).headers.getSetCookie(), ['a=1','b=2']);
  });
});
