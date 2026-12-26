import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

const ROOT = process.cwd();

describe('Final touches, privacy, and security checks', () => {
  it('blocks direct HTTP probes to backend source, repo configs, rules, and docs in server.ts', () => {
    const serverTs = fs.readFileSync(path.join(ROOT, 'server.ts'), 'utf8');
    assert.ok(serverTs.includes("replace(/\\/+/g, '/')"), 'must collapse repeated slashes before path blocking');
    assert.ok(serverTs.includes('^\\/server($|\\/|\\.ts$)'), 'must block /server, /server/*, and /server.ts');
    assert.ok(serverTs.includes('firestore\\.rules'), 'must block /firestore.rules');
    assert.ok(serverTs.includes('package\\.json'), 'must block /package.json');
    assert.ok(serverTs.includes('^\\/docs($|\\/)'), 'must block /docs/*');
    assert.ok(serverTs.includes('^\\/\\.github($|\\/)'), 'must block /.github/*');
    assert.ok(serverTs.includes('isDevViteBlueprintImport'), 'must allow Vite dev ?import for /firebase-blueprint.json');
    assert.ok(!/^\/services/m.test(serverTs), 'must not interfere with public /services route');
  });

  it('keeps server-only firebase-admin SDK out of client src/lib', () => {
    assert.equal(
      fs.existsSync(path.join(ROOT, 'src', 'lib', 'firebase-admin.ts')),
      false,
      'unused src/lib/firebase-admin.ts should not live inside client src/'
    );
  });

  it('exposes only anonymous aggregate integer counts on /api/public/stats', () => {
    const routesTs = fs.readFileSync(path.join(ROOT, 'server', 'routes.ts'), 'utf8');
    const idx = routesTs.indexOf("router.get('/public/stats'");
    assert.ok(idx !== -1, '/public/stats route must exist');
    const block = routesTs.slice(idx, idx + 1100);
    assert.ok(block.includes('SELECT status, COUNT(*) AS count FROM incidents GROUP BY status'));
    assert.ok(block.includes('checkRateLimit('), 'public stats endpoint must be rate-limited');
    for (const forbidden of ['display_id', 'title', 'description', 'severity', 'owner_id', 'email', 'reporter_id']) {
      assert.equal(block.includes(forbidden), false, `/public/stats must never query or return ${forbidden}`);
    }
  });

  it('keeps global themed scrollbar tokens in sync across light, dark, and high-contrast modes', () => {
    const css = fs.readFileSync(path.join(ROOT, 'src', 'index.css'), 'utf8');
    assert.ok(css.includes('--scrollbar-track: #EBF1F0;'));
    assert.ok(css.includes('--scrollbar-thumb-hover: #0F766E;'));
    assert.ok(css.includes('--scrollbar-track: #0B1111;'));
    assert.ok(css.includes('--scrollbar-thumb-active: #2DD4BF;'));
    assert.ok(css.includes('scrollbar-color: var(--scrollbar-thumb) var(--scrollbar-track);'));
    assert.ok(css.includes('*::-webkit-scrollbar-thumb'));
  });

  it('allows signed-in users to visit / and shows avatar + name in public and workspace navbars', () => {
    const appTsx = fs.readFileSync(path.join(ROOT, 'src', 'App.tsx'), 'utf8');
    assert.equal(appTsx.includes("pathname === '/' || pathname === '/login'"), false, 'signed-in users must not be redirected away from /');
    assert.ok(appTsx.includes('user={user}'), 'PublicLayout must receive user');
    assert.ok(appTsx.includes("onClick={() => navigatePath('/')}"), 'workspace header must include Home route');

    const publicNav = fs.readFileSync(path.join(ROOT, 'src', 'components', 'public', 'PublicNavbar.tsx'), 'utf8');
    assert.ok(publicNav.includes('user.avatarUrl'), 'PublicNavbar must render user avatar');
    assert.ok(publicNav.includes('displayName'), 'PublicNavbar must render user name');

    const statsBar = fs.readFileSync(path.join(ROOT, 'src', 'components', 'public', 'PublicStatsBar.tsx'), 'utf8');
    for (const label of ['Reported cases', 'In queue', 'Under investigation', 'Solved cases']) {
      assert.ok(statsBar.includes(label), `PublicStatsBar must display "${label}"`);
    }
  });
});
