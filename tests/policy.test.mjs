import test from 'node:test';
import assert from 'node:assert/strict';
import { auditUrl, checkUrl, createSafeFetch, EgressError, POLICY_KEYS, safeFetch } from 'egress-fetch';
import { createTestClient, pinnedLookup, verifyPeer } from 'egress-fetch/testing';

const host = 'https://a.test/';
const v4 = { address: '8.8.8.8', family: 4 };
const v6 = { address: '2606:4700:4700::1111', family: 6 };
const local = { address: '127.0.0.1', family: 4 };

test('canonical URL rules reject repaired authority, credentials, controls, zone IDs and byte overflow', () => {
  for (const [code, items] of Object.entries({
    EF_INVALID_URL: ['https:////example.org','http:a.test','https://','https://.','http://x..test',
      'http://a.test:', 'http://a.test:9x', 'http://[::1', ' http://a.test', 'http://a.test\\b',
      host + 'a\nb', host + '\x7f', host + 'é'.repeat(4100), host + 'x'.repeat(8193)],
    EF_USERINFO: ['http://user:pass@example.org', 'http://@example.org', 'http://user%40example.org@a.test'],
    EF_SCHEME: ['file:///etc', 'data:text/plain,test', 'ftp://a.test', 'gopher://a.test'],
    EF_PORT: ['https://a.test:8080','https://a.test:0'],
    EF_BLOCKED_HOST: ['https://localhost.', 'http://a.LOCALHOST', 'http://metadata.google.internal.'],
    EF_BLOCKED_IP: ['http://[fe80::1%25en0]/','http://0x7f000001','http://0177.1','http://127.1',
      'http://2130706433', 'https://%31%32%37.0.0.1', 'https://[::ffff:7f00:1]', 'http://[fd00:ec2::254]'],
  })) {
    for (const input of items) assert.equal(auditUrl(input).code, code, input);
  }
  assert(auditUrl(host + 'a'.repeat(8192 - host.length)).allowed);
  assert.equal(auditUrl(new URL('http://a.test'), { httpsOnly: true }).code, 'EF_SCHEME');
  assert.equal(auditUrl('http://a.test:80').dnsPending, true);
  assert.equal(auditUrl('https://[2606:4700:4700::1111]').dnsPending, false);
});

test('exact and wildcard hostname policy, IDNA, trailing dots, deny precedence and port policy', () => {
  const policy = { allowHosts: ['*.Example.org.', 'bücher.test'], denyHosts: ['PRIVATE.example.org'] };
  assert(auditUrl('https://a.b.example.org.', policy).allowed);
  assert(auditUrl('https://xn--bcher-kva.test', policy).allowed);
  for (const s of ['badexample.org', 'example.org', 'private.example.org.', 'example.org.a.test']) {
    assert.equal(auditUrl('https://' + s, policy).code, 'EF_BLOCKED_HOST');
  }
  assert(auditUrl('http://a.test:65535', { allowPorts: 'any' }).allowed);
  assert(!auditUrl(host, { allowPorts: [80] }).allowed);
  assert(!auditUrl(host, { allowHosts: [] }).allowed);
  assert(!auditUrl('https://[2606:4700:4700::1111]', { denyHosts: ['2606:4700:4700:0:0:0:0:1111'] }).allowed);
  assert(!auditUrl('http://localhost', { allowHosts: ['localhost'] }).allowed);
  assert(!auditUrl(host, { allowHosts: ['*'] }).allowed);
});

test('host lists match numeric IPv4 entries against the canonical URL host', () => {
  for (const [entry, address] of [
    ['0x8.8.8.8', '8.8.8.8'], ['010.0.0.1', '8.0.0.1'], ['127.1', '127.0.0.1'], ['2130706433', '127.0.0.1'],
  ]) {
    const url = 'https://' + address;
    const policy = { allowHosts: [entry], allowCidrs: [address + '/32'] };
    assert.equal(auditUrl(url, policy).allowed, true, entry);
    assert.equal(auditUrl(url, { ...policy, denyHosts: [entry] }).code, 'EF_BLOCKED_HOST', entry);
  }
  assert.equal(auditUrl(host, { denyHosts: ['*.127.1'] }).code, 'EF_INVALID_OPTION');
  assert.equal(auditUrl('https://8.8.8.8', { family: 6 }).code, 'EF_BLOCKED_IP');
  assert.equal(auditUrl('https://[' + v6.address + ']', { family: 4 }).code, 'EF_BLOCKED_IP');
});

test('IP literals never invoke DNS, including blocked and canonicalized literals', async () => {
  let calls = 0;
  const client = createTestClient({ resolver: () => { calls++; return [local]; } });
  assert.equal((await checkUrl('https://8.8.8.8')).pinnedIp, v4.address);
  assert.equal((await client.checkUrl('https://0x8080808')).pinnedIp, v4.address);
  await assert.rejects(client.safeFetch('https://127.1'), { code: 'EF_BLOCKED_IP' });
  assert.equal(calls, 0);
});

test('one DNS snapshot, answer boundaries, failure redaction and requested family', async () => {
  let calls = 0;
  const resolver = name => {
    assert.equal(name, 'a.test');
    calls++;
    return [v6, v4];
  };
  assert.equal((await createTestClient({ resolver }, { family: 4 }).checkUrl(host)).pinnedIp, v4.address);
  assert.equal(calls, 1);
  assert.equal((await createTestClient({ resolver }).checkUrl(host)).pinnedIp, v6.address);
  const answers = (entries, policy) => createTestClient({ resolver: () => entries }, policy);
  assert.equal((await answers(Array(64).fill(v4)).checkUrl(host)).pinnedIp, v4.address);
  for (const [records, code] of [
    [[], 'EF_DNS_EMPTY'], [Array(65).fill(v4), 'EF_DNS_FAIL'], [[{ ...v4, family: 6 }], 'EF_DNS_FAIL'],
    [[{ address: 'bad', family: 6 }], 'EF_DNS_FAIL'], [[v4, local], 'EF_BLOCKED_IP'],
    [[v4, { address: '::ffff:127.0.0.1', family: 6 }], 'EF_BLOCKED_IP'],
    [[{ address: 'fe80::1%en0', family: 6 }], 'EF_BLOCKED_IP'],
  ]) await assert.rejects(answers(records, { family: 4 }).safeFetch(host), { code });
  assert.equal((await answers([v4], { family: 6 }).checkUrl(host)).code, 'EF_DNS_FAIL');
  await assert.rejects(createTestClient({ resolver: () => { throw Error('private'); } }).safeFetch(host),
    { code: 'EF_DNS_FAIL', message: 'EF_DNS_FAIL' });
});

test('pinned lookup freezes the answer and verifies host in both callback modes', () => {
  const mutable = { ...v4 };
  const lookup = pinnedLookup('a.test', mutable);
  mutable.address = local.address;
  let count = 0;
  lookup('a.test', { all: true }, (err, answers) => {
    assert.ifError(err);
    assert.deepEqual(answers, [v4]);
    answers[0].address = local.address;
    count++;
  });
  lookup('a.test', {}, (err, ip, family) => {
    assert.ifError(err);
    assert.deepEqual({ address: ip, family }, v4);
    count++;
  });
  lookup('b.test', {}, err => { assert.equal(err.code, 'EF_PIN_MISMATCH'); count++; });
  assert.equal(count, 3);
  verifyPeer('2606:4700:4700:0:0:0:0:1111', v6);
  for (const ip of [undefined, local.address, '::ffff:8.8.8.8', 'bad']) {
    assert.throws(() => verifyPeer(ip, v4), { code: 'EF_PIN_MISMATCH' });
  }
});

test('total deadline and abort cover unresolved DNS, before network activity', async () => {
  const client = createTestClient({ resolver: () => new Promise(() => {}) }, { timeoutMs: 25 });
  await assert.rejects(client.safeFetch(host), { code: 'EF_TIMEOUT' });
  const controller = new AbortController();
  const result = client.safeFetch(host, { signal: controller.signal });
  setTimeout(() => controller.abort(), 10);
  await assert.rejects(result, { code: 'EF_ABORTED' });
  await assert.rejects(safeFetch(host, { signal: controller.signal }), { code: 'EF_ABORTED' });
});

test('proxy environment and argv fail before resolution', async () => {
  const original = process.env.NODE_USE_ENV_PROXY;
  const options = process.env.NODE_OPTIONS;
  const argv = process.execArgv;
  try {
    for (const value of ['1', 'tRUe']) {
      process.env.NODE_USE_ENV_PROXY = value;
      await assert.rejects(safeFetch(host), { code: 'EF_PROXY_UNSUPPORTED' });
    }
    delete process.env.NODE_USE_ENV_PROXY;
    for (const value of ['--use-env-proxy', '--trace-warnings --use-env-proxy=true --no-warnings',
      '"--use-env-proxy"', '--use-env-proxy=0']) {
      process.env.NODE_OPTIONS = value;
      await assert.rejects(safeFetch('invalid'), { code: 'EF_PROXY_UNSUPPORTED' });
    }
    process.env.NODE_OPTIONS = '--use-env-proxy-extra --title=--use-env-proxy';
    assert.equal(auditUrl(host).allowed, true);
    for (const flag of ['--use-env-proxy', '--use-env-proxy=true']) {
      process.execArgv = [...argv, flag];
      await assert.rejects(safeFetch(host), { code: 'EF_PROXY_UNSUPPORTED' });
    }
  } finally {
    process.execArgv = argv;
    if (options === undefined) delete process.env.NODE_OPTIONS;
    else process.env.NODE_OPTIONS = options;
    if (original === undefined) delete process.env.NODE_USE_ENV_PROXY;
    else process.env.NODE_USE_ENV_PROXY = original;
  }
});

test('factory clients reject all own policy keys before parsing URLs or resolving hosts', async () => {
  let calls = 0;
  const invalid = { code: 'EF_INVALID_OPTION', message: 'Factory clients do not accept per-call policy overrides' };
  for (const policy of [{}, { allowHosts: ['api.example.com'] }]) {
    const fixed = createSafeFetch(policy);
    const client = createTestClient({ resolver: () => { calls++; return []; } }, policy);
    for (const send of [fixed, client.safeFetch, client.safeFetchDetailed, client.checkUrl]) {
      for (const init of [{ allowCidrs: ['169.254.0.0/16'] }, { allowPorts: 'any' },
        { allowDowngrade: true }, { allowPrivate: true }, { allowHosts: ['api.example.com'] }]) {
        await assert.rejects(send('https://localhost/', init), invalid);
      }
      for (const key of POLICY_KEYS) {
        await assert.rejects(send('invalid', { [key]: undefined }), invalid);
        const hidden = Object.defineProperty({}, key, { get: () => assert.fail('read ' + key) });
        await assert.rejects(send('https://api.example.com/', hidden), invalid);
      }
      for (const key of ['resolver', 'ca', 'rejectUnauthorized', 'unknown', Symbol('hook')]) {
        await assert.rejects(send('invalid', { [key]: true }), { code: 'EF_INVALID_OPTION' });
      }
    }
    await assert.rejects(fixed('http://169.254.169.254/', { method: 'GET' }),
      { code: policy.allowHosts ? 'EF_BLOCKED_HOST' : 'EF_BLOCKED_IP' });
  }
  assert.equal(calls, 0);
});

test('production callers cannot inject transports and invalid standalone options fail', async () => {
  let touched = false;
  const options = { resolver: () => { touched = true; return [v4]; }, ca: 'unused', rejectUnauthorized: false };
  await assert.rejects(safeFetch(host, { ...options, allowHosts: ['x.test'] }),
    error => error instanceof EgressError && error.code === 'EF_BLOCKED_HOST');
  assert.equal(touched, false);
  for (const init of [{ maxRedirects: -1 }, { maxResponseBytes: NaN }, { timeoutMs: 0 },
    { family: 5 }, { allowPorts: [65536] }, { sensitiveHeaders: ['bad header'] }, { redirect: 'other' }]) {
    await assert.rejects(safeFetch(host, init), { code: 'EF_INVALID_OPTION' });
  }
});

test('unsupported input and byte caps reject prior to DNS', async () => {
  const send = body => safeFetch(host, { method: 'POST', body, maxRequestBodyBytes: 1 });
  await assert.rejects(send(new ReadableStream()), { code: 'EF_UNSUPPORTED_BODY' });
  for (const body of ['é', new Uint8Array(2), new ArrayBuffer(2), new Blob(['abc']),
    new URLSearchParams({ a: '1' }), new FormData()]) {
    await assert.rejects(send(body), { code: 'EF_BODY_TOO_LARGE' });
  }
});
