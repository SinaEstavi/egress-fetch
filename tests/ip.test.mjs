import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { BlockList, isIP } from 'node:net';
import { classifyIp, BLOCKED_RANGES, IANA_REGISTRY_AS_OF } from 'egress-fetch';

const fixture = JSON.parse(readFileSync(new URL('../fixtures/iana-2026-12-19.json', import.meta.url)));
const family = ip => isIP(ip) === 6 ? 'ipv6' : 'ipv4';
// Separate families. BlockList treats IPv4 as matching ::ffff:0:0/96.
const blocked = { 4: new BlockList(), 6: new BlockList() };
const globalV6 = new BlockList();
globalV6.addSubnet('2000::', 3, 'ipv6');
for (const [cidr] of [...fixture.ipv4, ...fixture.ipv6, ...fixture.additional]) {
  const [ip, width] = cidr.split('/');
  blocked[isIP(ip)].addSubnet(ip, +width, family(ip));
}
const expected = ip => !blocked[isIP(ip)].check(ip, family(ip)) &&
  (isIP(ip) === 4 || globalV6.check(ip, 'ipv6'));

test('registry fixture covers every listed prefix plus platform, multicast and deprecated ranges', () => {
  assert.equal(fixture.asOf, IANA_REGISTRY_AS_OF);
  assert.equal(fixture.ipv4.length, 26);
  assert.equal(fixture.ipv6.length, 25);
  const all = [...fixture.ipv4, ...fixture.ipv6, ...fixture.additional];
  for (const { cidr } of BLOCKED_RANGES) assert(all.some(([net]) => net === cidr), cidr);
  for (const [cidr, range, sample] of all) {
    const ip = sample ?? cidr.split('/')[0];
    const result = classifyIp(ip);
    assert.equal(result.allowed, false, cidr);
    assert.equal(result.range, range, cidr);
    assert.equal(expected(ip), false, cidr);
  }
  assert.equal(classifyIp('::127.0.0.1').range, 'ipv4-compatible');
  assert.equal(classifyIp('fd00:ec2::254').range, 'ula');
  assert.equal(classifyIp('169.254.169.254').range, 'link-local-metadata');
});

test('BlockList agrees on boundaries and the IPv6 positive policy', () => {
  for (const ip of ['9.255.255.255','11.0.0.0','100.63.255.255','100.127.255.255','100.128.0.0',
    '172.15.255.255','172.31.255.255','172.32.0.0','168.63.129.15','168.63.129.17',
    '192.0.1.0','198.19.255.255','198.20.0.0','223.255.255.255','239.255.255.255',
    '1fff:ffff::1','2000::','2001:1ff:ffff::','2001:200::','2001:db7::','2001:db9::',
    '2003::','2620:4f:8000:ffff::','2620:4f:8001::','3fff:fff::','3fff:1000::',
    '3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff','4000::','::2','fe7f::','febf::','feff::']) {
    assert.equal(classifyIp(ip).allowed, expected(ip), ip);
  }
  for (let i = 0; i < 256; ++i) {
    const ip = randomBytes(16).toString('hex').match(/..../g).join(':');
    assert.equal(classifyIp(ip).allowed, expected(ip), ip);
  }
});

test('256 random IPv4 values agree across mapped, dotted, uppercase, expanded and NAT64 representations', () => {
  for (let i = 0; i < 256; ++i) {
    const bytes = randomBytes(4);
    const ip = bytes.join('.');
    const hex = bytes.readUInt16BE().toString(16) + ':' + bytes.readUInt16BE(2).toString(16);
    const v4 = classifyIp(ip);
    assert.equal(v4.allowed, expected(ip), ip);
    for (const [prefix, label] of [['::ffff:', 'ipv4-mapped'], ['64:ff9b::', 'nat64']]) {
      const plain = prefix + hex;
      const expanded = (label === 'nat64' ? '0064:ff9b:0000:0000:0000:0000:' :
        '0000:0000:0000:0000:0000:ffff:') + hex.split(':').map(w => w.padStart(4,'0')).join(':');
      for (const form of [plain, prefix + ip, plain.toUpperCase(), expanded.toUpperCase()]) {
        const result = classifyIp(form);
        assert.equal(result.family, 6);
        assert.equal(result.range, label + ':' + v4.range);
        assert.equal(result.embeddedV4, ip);
        assert.equal(result.allowed, false);
        assert.equal(result.normalized, classifyIp(plain).normalized);
        assert.equal(classifyIp(form, { allowNat64Public: true }).allowed, label === 'nat64' && v4.allowed);
      }
    }
  }
});

test('explicit CIDR decisions precede defaults, including denied embedded IPv4', () => {
  const options = { allowCidrs: ['127.0.0.1/32', 'fd00::/8'], denyCidrs: ['fd01::/16', '127.0.0.2/32'] };
  assert(classifyIp('127.0.0.1', options).allowed);
  assert(!classifyIp('127.0.0.2', options).allowed);
  assert(!classifyIp('fd01::1', options).allowed);
  assert(classifyIp('fd02::1', options).allowed);
  assert(!classifyIp('::ffff:127.0.0.2', { ...options, allowCidrs: ['::/0'] }).allowed);
  assert(!classifyIp('64:ff9b::808:808', { denyCidrs: ['8.8.8.8/32'], allowNat64Public: true }).allowed);
  assert(classifyIp('10.0.0.1', { allowPrivate: true }).allowed);
  assert(!classifyIp('169.254.169.254', { allowPrivate: true }).allowed);
  assert(!classifyIp('192.168.0.1', { allowPrivate: true, denyCidrs: ['0.0.0.0/0'] }).allowed);
  assert(!classifyIp('::ffff:8.8.8.8', { allowCidrs: ['8.8.8.8/32'] }).allowed);
});

test('invalid IP and CIDR inputs fail closed', () => {
  for (const ip of ['127.1', '127.0.0.01', '010.0.0.0', '1::%en0', ':::', 'garbage', '[::1]', '']) {
    assert.throws(() => classifyIp(ip), { code: 'EF_INVALID_IP' });
  }
  for (const cidr of ['10.0.0.0/33', '::/129', '::/', '::/1/2', '10/8', '0.0.0.0/-1']) {
    assert.throws(() => classifyIp('1.1.1.1', { denyCidrs: [cidr] }));
  }
  assert(Object.isFrozen(BLOCKED_RANGES) && BLOCKED_RANGES.every(Object.isFrozen));
});
