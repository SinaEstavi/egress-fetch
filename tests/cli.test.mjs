import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const read = path => readFileSync(path,'utf8');
const cli = (args, expected = 0, flags = []) => {
  if (args[0] === 'selftest' && process.env.EGRESS_FETCH_TEST_TRANSPORT === 'socketpair') {
    flags = ['--import', './tests/socketpair.mjs', ...flags];
  }
  const r = spawnSync(process.execPath, [...flags, 'dist/cli.js', ...args], { encoding: 'utf8', timeout: 15000 });
  assert.ifError(r.error);
  assert.equal(r.status, expected, [args.join(' '), r.stdout, r.stderr].join('\n'));
  return r.stdout.trim();
};
const json = (args, expected) => JSON.parse(cli([...args, '--json'], expected));

test('audit defaults to static checks and accepts explicit DNS and policy flags', () => {
  assert.equal(json(['audit', 'https://a.test']).dnsPending, true);
  assert.equal(json(['audit', 'http://8.8.8.8', '--resolve']).pinnedIp, '8.8.8.8');
  assert.equal(json(['audit', 'http://127.1'], 1).range, 'loopback');
  assert.equal(json(['audit', 'http://a.test', '--https-only'], 1).code, 'EF_SCHEME');
  assert.equal(json(['audit', 'https://a.test:8443'], 1).code, 'EF_PORT');
  assert(json(['audit', 'https://a.test:8443','--allow-port','8080','--allow-port','8443']).allowed);
  assert.equal(json(['audit', 'invalid'], 2).code, 'EF_INVALID_URL');
});

test('classify, help and version are available offline', () => {
  assert.equal(json(['classify','1.1.1.1']).range, 'public');
  assert.equal(json(['classify','::ffff:127.0.0.1'], 1).embeddedV4, '127.0.0.1');
  assert.equal(json(['classify','n/a'], 2).code, 'EF_INVALID_IP');
  assert.deepEqual(json(['--help']).usage, cli(['--help']).split('\n'));
  assert.equal(cli(['--version']), JSON.parse(read('package.json')).version);
});

test('invalid CLI flags, bounds, arity and commands are usage errors', () => {
  for (const args of [[], ['bad'], ['audit'], ['demo','extra'], ['--help','--oops'], ['classify','::','--resolve'],
    ['demo','--https-only'], ['selftest','--bad'], ['audit','https://a.test','--allow-port'],
    ...['-1','0','1.2','65536','5e2','0x50'].map(n => ['audit','http://a.test','--allow-port',n])]) {
    cli(args, 2);
  }
});

test('permission-limited demo matches docs and reports only static decisions', () => {
  const demo = cli(['demo'], 0, ['--permission', '--allow-fs-read=./dist']);
  assert.equal(demo, cli(['demo']));
  assert(read('README.md').includes('\n' + demo + '\n'));
  assert.deepEqual(json(['demo']).map(r => r.allowed), [true,false,false,false]);
  const optional = JSON.parse(read('agents.json'));
  assert.equal(optional.optional, true);
  assert.equal(optional.name, 'egress-fetch');
});

test('CLI selftest runs offline loopback vectors and README output matches', () => {
  const r = json(['selftest']);
  assert.equal(r.ok, true);
  assert.deepEqual(r.failures, []);
  assert(r.vectors >= 65);
  assert.equal(r.vectors, r.passed);
  const text = cli(['selftest']);
  assert(text.includes(r.vectors + '/' + r.vectors));
  assert(read('README.md').includes('\n' + text + '\n'));
  assert(read('README.md').includes(JSON.stringify(r)));
});
