import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { auditUrl, classifyIp, IANA_REGISTRY_AS_OF, safeFetch } from './index.js';
import { createTestClient, pinnedLookup, verifyPeer } from './testing.js';
import { loopback, startLoopback, testPolicy } from './loopback.js';

type Check = (name: string, test: () => unknown) => Promise<void>;

async function staticVectors(check: Check) {
  const file = new URL(`../fixtures/iana-${IANA_REGISTRY_AS_OF}.json`, import.meta.url);
  const { ipv4, ipv6, additional } = JSON.parse(readFileSync(file, 'utf8'));
  for (const [cidr, range, sample] of [...ipv4, ...ipv6, ...additional]) {
    await check(cidr, () => {
      const result = classifyIp(sample ?? cidr.split('/')[0]);
      assert.equal(result.allowed, false);
      assert.equal(result.range, range);
    });
  }
  for (const host of ['0x7f.1', '0177.0.0.1', '2130706433', '127.1', '169.254.169.254',
    '[fd00:ec2::254]', '[::ffff:127.0.0.1]', '[::ffff:7f00:1]', '[::ffff:8.8.8.8]',
    '[::2]', '[64:ff9b::7f00:1]', '[64:ff9b::808:808]', '[fe80::1%25en0]',
    '[2002:7f00:1::]', '[2001:0:1234::1]']) {
    await check(host, () => assert.equal(auditUrl('https://' + host).allowed, false));
  }
  await check('NAT64 opt-in', () => {
    assert(classifyIp('64:ff9b::808:808', { allowNat64Public: true }).allowed);
    assert(!classifyIp('64:ff9b::a00:1', { allowNat64Public: true }).allowed);
  });
  await check('public IPv6', () => assert(classifyIp('2606:4700:4700::1111').allowed));
  await check('hostname policy', () => assert(!auditUrl('https://x.localhost.').allowed));
  await check('DNS pending', () => assert(auditUrl('https://a.test').dnsPending));
  const lookup = pinnedLookup('a.test', loopback);
  await check('lookup scalar', () => lookup('a.test', {}, (error, ip, family) => {
    assert.ifError(error);
    assert.equal(ip, loopback.address);
    assert.equal(family, 4);
  }));
  await check('lookup all', () => lookup('a.test', { all: true }, (error, ips) => {
    assert.ifError(error);
    assert.deepEqual(ips, [loopback]);
  }));
  await check('lookup hostname', () => lookup('other.test', {}, e => assert.equal(e?.code, 'EF_PIN_MISMATCH')));
  await check('peer mismatch', () => assert.throws(() => verifyPeer('127.0.0.2', loopback), { code: 'EF_PIN_MISMATCH' }));
  await check('public to loopback DNS', async () => {
    let calls = 0;
    const client = createTestClient({ resolver: () => ++calls === 1 ? [{ address: '8.8.8.8', family: 4 }] : [loopback] });
    const first = await client.checkUrl('http://a.test');
    assert(first.allowed && first.pinnedIp === '8.8.8.8');
    assert.equal(calls, 1);
    assert(!(await client.checkUrl('http://a.test')).allowed);
  });
  await check('mixed A and AAAA', async () => {
    const mixed = createTestClient({
      resolver: () => [{ address: '8.8.8.8', family: 4 }, { address: '::1', family: 6 }],
    });
    const result = await mixed.checkUrl('http://a.test');
    assert(!result.allowed && result.code === 'EF_BLOCKED_IP');
  });
  await check('proxy environment', async () => {
    const prev = process.env.NODE_USE_ENV_PROXY;
    process.env.NODE_USE_ENV_PROXY = '1';
    try { await assert.rejects(safeFetch('http://127.0.0.1'), { code: 'EF_PROXY_UNSUPPORTED' }); }
    finally {
      if (prev === undefined) delete process.env.NODE_USE_ENV_PROXY;
      else process.env.NODE_USE_ENV_PROXY = prev;
    }
  });
}

async function socketVectors(check: Check) {
  const lab = await startLoopback((req, res) => {
    const route = req.url!;
    const redirects: Record<string, string> = {
      '/literal': 'http://127.0.0.2/', '/hostname': 'http://blocked.test/',
      '/same': '/echo', '/cross': lab.b + '/echo', '/down': lab.a,
      '/back': lab.b + '/same-origin', '/same-origin': lab.a + '/echo',
    };
    if (redirects[route]) return void res.writeHead(302, { Location: redirects[route] }).end();
    switch (route) {
      case '/echo': return void res.end([req.headers.authorization, req.headers.cookie].join('|'));
      case '/bomb': return void res.writeHead(200, { 'Content-Encoding': 'gzip' }).end(gzipSync(Buffer.alloc(65536)));
      case '/slow': {
        const timer = setInterval(() => res.socket?.write('x'), 10);
        res.on('close', () => clearInterval(timer));
        res.socket?.write('HTTP/1.1 200 OK\r\nX-Slow: ');
        return;
      }
      case '/204': case '/304': return void res.writeHead(Number(route.slice(1))).end();
      default: res.end('ok');
    }
  });
  const { safeFetch: get, a, tls } = lab;
  try {
    await check('single snapshot peer', async () => {
      let calls = 0;
      const client = createTestClient({ resolver: () => ++calls === 1 ? [loopback] :
        [{ address: '127.0.0.2', family: 4 }] }, testPolicy);
      const info = await client.safeFetchDetailed(a);
      assert.deepEqual(info.pinnedIps, [loopback.address]);
      assert.equal(await info.response.text(), 'ok');
      assert.equal(calls, 1);
    });
    await check('TLS identity', async () => assert.equal(await (await get(tls)).text(), 'ok'));
    await check('redirect literal', () => assert.rejects(get(a + '/literal'), { code: 'EF_BLOCKED_IP' }));
    await check('redirect hostname', () => assert.rejects(get(a + '/hostname'), { code: 'EF_BLOCKED_IP' }));
    await check('TLS downgrade', () => assert.rejects(get(tls + '/down'), { code: 'EF_DOWNGRADE' }));
    for (const path of ['/same', '/cross', '/back']) {
      await check('credentials ' + path, async () => {
        const res = await get(a + path, { headers: { authorization: 'test', cookie: 'a=b' } });
        assert.equal(await res.text(), path === '/same' ? 'test|a=b' : '|');
      });
    }
    await check('decoded cap', () => assert.rejects(
      lab.withPolicy({ maxResponseBytes: 512 }).safeFetch(a + '/bomb'), { code: 'EF_BODY_TOO_LARGE' }));
    await check('wire cap', () => assert.rejects(
      lab.withPolicy({ maxEncodedBytes: 1 }).safeFetch(a), { code: 'EF_BODY_TOO_LARGE' }));
    await check('request cap', () => assert.rejects(
      lab.withPolicy({ maxRequestBodyBytes: 1 }).safeFetch(a, { method: 'POST', body: 'ok' }),
      { code: 'EF_BODY_TOO_LARGE' }));
    await check('slow headers', () => assert.rejects(
      lab.withPolicy({ headersTimeoutMs: 50 }).safeFetch(a + '/slow'), { code: 'EF_TIMEOUT' }));
    for (const code of [204, 304]) {
      await check('null ' + code, async () => {
        const res = await get(a + '/' + code);
        assert.equal(res.status, code);
        assert.equal(res.body, null);
      });
    }
    await check('HEAD', async () => assert.equal((await get(a, { method: 'HEAD' })).body, null));
  } finally { lab.close(); }
}

export async function selftest() {
  let passed = 0;
  let vectors = 0;
  const failures: string[] = [];
  const check: Check = async (name, test) => {
    vectors++;
    try { await test(); passed++; }
    catch (error) { failures.push(name + ' ' + ((error as NodeJS.ErrnoException).code ?? 'failed')); }
  };
  await staticVectors(check);
  try { await socketVectors(check); }
  catch (error) { failures.push('loopback setup ' + ((error as NodeJS.ErrnoException).code ?? 'failed')); }
  return { ok: !failures.length, vectors, passed, failures };
}
