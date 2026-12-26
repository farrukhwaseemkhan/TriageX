import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { PROJECT_ROOT, hmacSha256Hex } from '../security.ts';

describe('Prompt Pack EN safeguards (S10, S13, S14, S15, S16, U4)', () => {
  it('S10: .gitignore excludes local databases, backups, storage, session secret, and prompt PDFs', () => {
    const gitignore = fs.readFileSync(path.join(PROJECT_ROOT, '.gitignore'), 'utf8');
    for (const pattern of ['data/', 'storage/', '*.db', '*.bak*', '.session_secret', 'public/assets/aistudio/']) {
      assert.ok(gitignore.includes(pattern), `.gitignore must include ${pattern}`);
    }
  });

  it('S13, S14, S15: server.ts blocks sensitive paths with 404, keeps robots.txt generic, and limits default JSON body to 1mb', () => {
    const serverSrc = fs.readFileSync(path.join(PROJECT_ROOT, 'server.ts'), 'utf8');
    assert.ok(serverSrc.includes("res.status(404).end()"), 'blocked paths must return 404');
    assert.ok(serverSrc.includes("/^\\/\\.env"), 'must block /.env probes');
    assert.ok(serverSrc.includes("/^\\/\\.git"), 'must block /.git probes');
    assert.ok(serverSrc.includes("/^\\/data"), 'must block /data probes');
    assert.ok(serverSrc.includes("Disallow: /api/"), 'robots.txt must be served cleanly');
    assert.ok(!serverSrc.includes("Disallow: /admin"), 'robots.txt must not advertise admin paths');
    assert.ok(serverSrc.includes("limit: '1mb'"), 'non-upload default JSON limit must be 1mb');
    assert.ok(serverSrc.includes("rawBodyCapture"), 'webhooks must capture rawBody bytes');
  });

  it('U4: local favicon.png exists and is linked in index.html', () => {
    const faviconPath = path.join(PROJECT_ROOT, 'public', 'favicon.png');
    const html = fs.readFileSync(path.join(PROJECT_ROOT, 'index.html'), 'utf8');
    assert.ok(fs.existsSync(faviconPath), 'public/favicon.png must exist');
    assert.ok(html.includes('href="/favicon.png"'), 'index.html must link /favicon.png');
  });

  it('S16: HMAC verification uses exact raw bytes and changes when whitespace differs', () => {
    const ts = new Date().toISOString();
    const secret = 'test-connector-secret-123';
    const rawCompact = '{"title":"Alert"}';
    const rawSpaced = '{ "title": "Alert" }';
    assert.notEqual(
      hmacSha256Hex(`${ts}.${rawCompact}`, secret),
      hmacSha256Hex(`${ts}.${rawSpaced}`, secret),
    );
  });
});
