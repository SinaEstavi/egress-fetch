#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { auditUrl, checkUrl, classifyIp, EgressError } from './index.js';

const help = [
  'egress-fetch audit <url> [--resolve] [--allow-port N]... [--https-only] [--json]',
  'egress-fetch classify <ip> [--json]',
  'egress-fetch selftest [--json]',
  'egress-fetch demo [--json]',
  'egress-fetch --help [--json]',
  'egress-fetch --version',
];
const args = process.argv.slice(2);
const json = args.includes('--json');
function print(result: unknown, text?: string) {
  console.log(json ? JSON.stringify(result) : text ?? JSON.stringify(result, null, 2));
}
function usage(): never { throw new Error('usage'); }

async function main(): Promise<number> {
  const command = args.shift();
  if (command === '--version' && !args.length) {
    console.log('0.1.1');
    return 0;
  }
  const { positionals, values } = parseArgs({ args, allowPositionals: true, options: {
    json: { type: 'boolean' },
    resolve: { type: 'boolean' }, 'https-only': { type: 'boolean' },
    'allow-port': { type: 'string', multiple: true },
  } });
  if (command !== 'audit' && Object.keys(values).some(key => key !== 'json')) usage();
  if (positionals.length !== (command === 'audit' || command === 'classify' ? 1 : 0)) usage();
  const input = positionals[0]!;
  switch (command) {
    case '--help':
      print({ usage: help }, help.join('\n'));
      return 0;
    case 'audit': {
      const extra = values['allow-port']?.map(n => {
        if (!/^[1-9]\d{0,4}$/.test(n) || Number(n) > 65535) usage();
        return Number(n);
      }) ?? [];
      const options = { httpsOnly: !!values['https-only'], allowPorts: [80, 443, ...extra] };
      const result = values.resolve ? await checkUrl(input, options) : auditUrl(input, options);
      print(result);
      if (result.allowed) return 0;
      return result.code === 'EF_INVALID_URL' ? 2 : 1;
    }
    case 'classify': {
      const result = classifyIp(input);
      print(result);
      return result.allowed ? 0 : 1;
    }
    case 'demo': {
      const rows = ['https://example.org/', 'http://0x7f.1/', 'http://169.254.169.254/',
        'https://[::ffff:127.0.0.1]/'].map(url => ({ url, ...auditUrl(url) }));
      print(rows, rows.map(row => `${row.url}  ${row.allowed ? 'DNS pending' : row.code + ' ' + row.range}`).join('\n'));
      return 0;
    }
    case 'selftest': {
      const { selftest } = await import('./selftest.js');
      const result = await selftest();
      print(result, result.ok ? `PASS ${result.passed}/${result.vectors} vectors (offline, loopback HTTP + HTTPS)` : undefined);
      return result.ok ? 0 : 1;
    }
    default: usage();
  }
}

try { process.exitCode = await main(); }
catch (error) {
  const code = error instanceof EgressError ? error.code : 'EF_USAGE';
  print({ code }, code + '\n' + help.join('\n'));
  process.exitCode = 2;
}
