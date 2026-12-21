import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { nginxHybridServer, dockerComposeHybridProxy, HYBRID_TLS_GROUPS } from '../src/lib/hybridTlsTemplates';

const opts = { port: 8443, upstream: 'http://127.0.0.1:8080' };
const directives = (conf: string) => conf.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));

test('nginx template uses the real directive, hybrid first with a classical fallback', () => {
  const d = directives(nginxHybridServer(opts));
  assert.ok(d.includes(`ssl_ecdh_curve ${HYBRID_TLS_GROUPS};`));
  assert.ok(!d.some(l => l.startsWith('ssl_curves')), 'ssl_curves is not an nginx directive');
  assert.match(HYBRID_TLS_GROUPS, /^X25519MLKEM768:X25519:/);
});

test('TLS 1.3 suites are not placed in ssl_ciphers, which nginx rejects', () => {
  const d = directives(nginxHybridServer(opts));
  assert.ok(!d.some(l => l.startsWith('ssl_ciphers')));
  assert.ok(d.some(l => l.startsWith('ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384')));
});

test('compose file uses a public image and escapes nginx variables', () => {
  const yml = dockerComposeHybridProxy(8443);
  assert.ok(!yml.includes('quarkshield/pqc-proxy-sidecar'));
  assert.ok(yml.includes('$$host'));
  assert.ok(!/[^$]\$[a-z]/.test(yml), 'unescaped $ would be interpolated by compose');
});

test('docker compose accepts the file and restores the nginx variables', t => {
  if (spawnSync('docker', ['compose', 'version']).status !== 0) return t.skip('docker compose not installed');
  const dir = mkdtempSync(join(tmpdir(), 'qs-compose-'));
  try {
    writeFileSync(join(dir, 'compose.yml'), dockerComposeHybridProxy(8443));
    const out = JSON.parse(execFileSync('docker', ['compose', '-f', join(dir, 'compose.yml'), 'config', '--format', 'json', '--no-interpolate']).toString());
    assert.equal(out.services['pqc-proxy'].image, 'nginx:stable-trixie');
    const real = JSON.parse(execFileSync('docker', ['compose', '-f', join(dir, 'compose.yml'), 'config', '--format', 'json']).toString());
    const content = real.configs.pqc_proxy_conf.content.replace(/\$\$/g, '$').trim();
    assert.equal(content, nginxHybridServer({ port: 8443, upstream: 'http://legacy-app:8080' }).trim());
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
