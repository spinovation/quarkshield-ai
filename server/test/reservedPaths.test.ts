import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import { AddressInfo } from 'net';
import { isReservedPath } from '../src/utils/reservedPaths';

test('plain /api and /downloads paths are reserved', () => {
  for (const p of ['/api/x', '/downloads/file.docx', '/downloads/', '/downloads', '/api']) {
    assert.equal(isReservedPath(p), true, p);
  }
});

test('encoded, doubled-slash, dot-segment and mixed-case spellings are reserved', () => {
  for (const p of [
    '/%64ownloads/file.docx',
    '/d%6Fwnloads/file.docx',
    '/downloads%2Ffile.docx',
    '/%2Fdownloads/file.docx',
    '//downloads/file.docx',
    '/x/../downloads/file.docx',
    '/x/%2E%2E/downloads/file.docx',
    '/./downloads/file.docx',
    '/Downloads/file.docx',
    '/%41pi/users',
    '/downloads\\file.docx',
    '/%5Cdownloads/file.docx',
    // send treats "a\b" as ONE segment on POSIX, so the ".." lands in downloads.
    '/a\\b/../downloads/file.docx',
    '/a%5cb/../downloads/file.docx',
    '/a%5Cb/%2e%2e/downloads/file.docx',
    '/a%5cb%2f..%2fdownloads%2ffile.docx',
    '/a%5cb/c/../../downloads/file.docx',
    '/a%5cb/../api/users',
    // A case-insensitive filesystem opens these as "downloads".
    '/download%C5%BF/file.docx',
    '/downloads./file.docx',
    '/downloads%20/file.docx',
    '/downloads%00/file.docx',
  ]) {
    assert.equal(isReservedPath(p), true, p);
  }
});

test('a path that cannot be decoded is reserved', () => {
  assert.equal(isReservedPath('/%E0%A4%A/x'), true);
});

test('pages and assets are not reserved', () => {
  for (const p of ['/', '/download', '/pricing', '/assets/index-abc.js', '/favicon.ico', '/docs/LINUX_USER_GUIDE.md', '/apidocs', '/downloads-info']) {
    assert.equal(isReservedPath(p), false, p);
  }
});

// The real thing: the same guard in front of express.static over a folder shaped
// like the UI build, asked for the file by every spelling above.
test('express.static behind the guard never serves <dist>/downloads', async () => {
  const dist = fs.mkdtempSync(path.join(os.tmpdir(), 'qs-dist-'));
  fs.mkdirSync(path.join(dist, 'downloads'));
  fs.writeFileSync(path.join(dist, 'downloads', 'secret.docx'), 'SECRET');
  fs.writeFileSync(path.join(dist, 'index.html'), '<html>app</html>');
  fs.writeFileSync(path.join(dist, 'favicon.ico'), 'ICON');

  const build = (guarded: boolean) => {
    const app = express();
    if (guarded) {
      app.use((req, res, next) => (isReservedPath(req.path) ? res.status(404).json({ error: 'Not found' }) : next()));
    } else {
      // The check this replaces, to prove the test would have caught the bug.
      app.use((req, res, next) =>
        req.path.startsWith('/api/') || req.path.startsWith('/downloads/') ? res.status(404).json({ error: 'Not found' }) : next());
    }
    app.use(express.static(dist));
    app.get('*', (_req, res) => res.sendFile(path.join(dist, 'index.html')));
    return app;
  };
  const get = (port: number, rawPath: string) =>
    new Promise<{ status: number; body: string }>((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port, path: rawPath, method: 'GET' }, (res) => {
        let body = '';
        res.on('data', (c) => (body += c));
        res.on('end', () => resolve({ status: res.statusCode || 0, body }));
      });
      req.on('error', reject);
      req.end();
    });
  const spellings = [
    '/downloads/secret.docx',
    '/%64ownloads/secret.docx',
    '/d%6Fwnloads/secret.docx',
    '/downloads%2Fsecret.docx',
    '//downloads/secret.docx',
    '/x/../downloads/secret.docx',
    '/x/%2E%2E/downloads/secret.docx',
    '/./downloads/secret.docx',
    '/Downloads/secret.docx',
    '/%2564ownloads/secret.docx',
    '/downloads/secret.docx?x=1',
    '/%64ownloads/secret.docx?x=1',
    '/a\\b/../downloads/secret.docx',
    '/a%5cb/../downloads/secret.docx',
    '/a%5Cb/%2e%2e/downloads/secret.docx',
    '/a%5cb%2f..%2fdownloads%2fsecret.docx',
    '/assets%5cx/../downloads/secret.docx',
    '/a%5cb/c/../../downloads/secret.docx',
    '/download%C5%BF/secret.docx',
  ];

  const start = (guarded: boolean) =>
    new Promise<http.Server>((resolve) => {
      const server = build(guarded).listen(0, '127.0.0.1', () => resolve(server));
    });
  const old = await start(false);
  const fixed = await start(true);
  try {
    const oldPort = (old.address() as AddressInfo).port;
    const fixedPort = (fixed.address() as AddressInfo).port;

    const leakedBefore: string[] = [];
    for (const p of spellings) {
      if ((await get(oldPort, p)).body.includes('SECRET')) leakedBefore.push(p);
    }
    assert.ok(leakedBefore.includes('/%64ownloads/secret.docx'), 'the old check should leak the encoded path, or this test proves nothing');
    assert.ok(leakedBefore.includes('/a%5cb/../downloads/secret.docx'), 'the old check should leak the backslash path, or this test proves nothing');

    for (const p of spellings) {
      const r = await get(fixedPort, p);
      assert.ok(!r.body.includes('SECRET'), `${p} served the file (status ${r.status})`);
    }
    // Ordinary pages and assets still work.
    assert.equal((await get(fixedPort, '/favicon.ico')).body, 'ICON');
    assert.equal((await get(fixedPort, '/pricing')).status, 200);
    assert.equal((await get(fixedPort, '/download')).status, 200);
    fs.writeFileSync(path.join(dist, 'my file.txt'), 'SPACE');
    fs.writeFileSync(path.join(dist, '100%done.txt'), 'PERCENT');
    assert.equal((await get(fixedPort, '/my%20file.txt')).body, 'SPACE');
    assert.equal((await get(fixedPort, '/100%25done.txt')).body, 'PERCENT');
  } finally {
    old.close();
    fixed.close();
    fs.rmSync(dist, { recursive: true, force: true });
  }
});
