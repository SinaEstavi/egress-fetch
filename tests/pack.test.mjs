import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert/strict';
import test from 'node:test';

test('offline npm pack installs into a fresh ESM consumer without runtime dependencies', t => {
  const cwd = mkdtempSync(join(tmpdir(), 'egress-fetch-pack-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const npm = (args, where) => execFileSync('npm', [...args, '--offline', '--ignore-scripts',
    '--no-audit', '--no-fund', '--cache', join(cwd, 'cache')], { cwd: where, encoding: 'utf8' });
  const [pack] = JSON.parse(npm(['pack', '--json', '--pack-destination', cwd], process.cwd()));
  for (const name of ['dist/index.d.ts','dist/testing.d.ts','dist/cli.js','fixtures/loopback.pem',
    'fixtures/iana-2026-12-19.json','README.md','SKILL.md','llms.txt','agents.json','CHANGELOG.md',
    'docs/public-facts-sheet.md','docs/claims.md','CITATION.cff']) {
    assert(pack.files.some(file => file.path === name), name);
  }
  npm(['install', '--prefix', cwd, '--no-package-lock', join(cwd, pack.filename)], cwd);
  const pkg = JSON.parse(readFileSync(join(cwd, 'node_modules/egress-fetch/package.json'), 'utf8'));
  assert.deepEqual(pkg.dependencies, {});
  execFileSync(process.execPath, ['--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    const before = globalThis.fetch;
    const api = await import('egress-fetch');
    const { createTestClient } = await import('egress-fetch/testing');
    assert.equal(typeof createTestClient, 'function');
    assert.equal(api.createTestClient, undefined);
    assert.equal(globalThis.fetch, before);
    assert.equal(api.auditUrl('http://localhost').code, 'EF_BLOCKED_HOST');
    await assert.rejects(api.safeFetch('http://127.1'), {code: 'EF_BLOCKED_IP'});
  `], { cwd });
  const output = execFileSync(join(cwd, 'node_modules/.bin/egress-fetch'), ['demo', '--json'], { cwd });
  assert.equal(JSON.parse(output)[0].dnsPending, true);
});
