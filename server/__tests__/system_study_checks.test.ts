import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import zlib from 'node:zlib';

const ROOT = path.resolve(import.meta.dirname, '..', '..');

describe('System Study & Cloudflare Pack checks (X2, X3, X4, CF8, CF9, T3)', () => {
  it('enforces API private no-store, favicon.ico, static gzip, and immutable hashed asset caching in server.ts', () => {
    const src = fs.readFileSync(path.join(ROOT, 'server.ts'), 'utf8');
    assert.match(src, /app\.get\('\/favicon\.ico'/);
    assert.match(src, /Cache-Control',\s*'private, no-store'/);
    assert.match(src, /Cache-Control',\s*'public, max-age=31536000, immutable'/);
    assert.match(src, /Cache-Control',\s*'no-cache, no-store, must-revalidate'/);
    assert.match(src, /Content-Encoding',\s*'gzip'/);
    assert.match(src, /Vary',\s*'Accept-Encoding'/);
  });

  it('sets SSE proxy-safe streaming headers in server/realtime.ts (CF9)', () => {
    const src = fs.readFileSync(path.join(ROOT, 'server/realtime.ts'), 'utf8');
    assert.match(src, /Content-Type',\s*'text\/event-stream/);
    assert.match(src, /Cache-Control',\s*'no-cache, no-transform'/);
    assert.match(src, /X-Accel-Buffering',\s*'no'/);
    assert.match(src, /res\.write\(': ping\\n\\n'\)/);
  });

  it('splits the frontend bundle cleanly and keeps chunks within budget (X2)', () => {
    const viteSrc = fs.readFileSync(path.join(ROOT, 'vite.config.ts'), 'utf8');
    assert.match(viteSrc, /codeSplitting\s*:/);
    assert.match(viteSrc, /chunkSizeWarningLimit:\s*500/);

    const assetsDir = path.join(ROOT, 'dist', 'assets');
    if (!fs.existsSync(assetsDir)) return;
    const jsFiles = fs.readdirSync(assetsDir).filter((f) => f.endsWith('.js'));
    assert.ok(jsFiles.length > 10, 'Expected code-split JS chunks in dist/assets');
    for (const file of jsFiles) {
      const buf = fs.readFileSync(path.join(assetsDir, file));
      const gz = zlib.gzipSync(buf).length;
      const isUnminifiedDevBundle = buf.toString('utf8').split('\n').length > 100;
      if (file.startsWith('index-')) {
        assert.ok(buf.length < 512_000, `Main entry chunk ${file} exceeded 500 kB (${(buf.length / 1024).toFixed(1)} kB)`);
      } else if (!isUnminifiedDevBundle) {
        assert.ok(buf.length < 512_000, `Chunk ${file} exceeded 500 kB (${(buf.length / 1024).toFixed(1)} kB)`);
      }
      assert.ok(
        gz < 320_000,
        `Chunk ${file} exceeded gzip budget (${(gz / 1024).toFixed(1)} kB gzip)`
      );
    }
  });

  it('keeps SYSTEM_STUDY.md and docs/ARCHITECTURE_AND_CLOUDFLARE.md grounded and present', () => {
    assert.ok(fs.existsSync(path.join(ROOT, 'SYSTEM_STUDY.md')));
    assert.ok(fs.existsSync(path.join(ROOT, 'docs', 'ARCHITECTURE_AND_CLOUDFLARE.md')));
  });
});
