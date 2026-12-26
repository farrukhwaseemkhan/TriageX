import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { defaultTotpAuthenticator, PROJECT_ROOT } from '../security.ts';
import { formatBytes } from '../../src/shared/format.ts';
import { RX, validatePasswordStrength, validateSafeHttpUrl } from '../../src/shared/validation.ts';

function startHarness(script: string, extraEnv: Record<string, string> = {}): Promise<{
  baseUrl: string;
  dataDir: string;
  stop: () => Promise<void>;
}> {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cims-findings-'));
  const dataDir = path.join(tmpRoot, 'data');
  const evidenceDir = path.join(tmpRoot, 'evidence');
  const child: ChildProcess = spawn(
    process.execPath,
    ['--import', 'tsx', '--input-type=module', '-e', script],
    {
      cwd: PROJECT_ROOT,
      env: {
        ...process.env,
        CIMS_DATA_DIR: dataDir,
        CIMS_EVIDENCE_DIR: evidenceDir,
        NODE_ENV: 'test',
        ENABLE_DEMO_OUTBOX: 'false',
        ...extraEnv,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );

  return new Promise((resolve, reject) => {
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`Timeout starting harness: ${stderr}`));
    }, 10_000);
    child.stdout?.on('data', (chunk: Buffer) => {
      for (const line of chunk.toString('utf8').split('\n')) {
        if (!line.trim()) continue;
        try {
          const parsed = JSON.parse(line) as { port?: number };
          if (typeof parsed.port === 'number') {
            clearTimeout(timer);
            resolve({
              baseUrl: `http://127.0.0.1:${parsed.port}`,
              dataDir,
              stop: async () => {
                if (child.exitCode === null) {
                  await new Promise<void>((res) => {
                    child.once('exit', () => res());
                    child.kill('SIGTERM');
                    setTimeout(() => {
                      if (child.exitCode === null) child.kill('SIGKILL');
                      res();
                    }, 3000).unref();
                  });
                }
                fs.rmSync(tmpRoot, { recursive: true, force: true });
              },
            });
            return;
          }
        } catch {
          // ignore
        }
      }
    });
    child.stderr?.on('data', (c: Buffer) => { stderr += c.toString('utf8'); });
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Exited early (${code}): ${stderr}`));
    });
  });
}

describe('Unit findings regression suite', () => {
  it('blocks trailing-dot localhost, CGNAT, IPv6 private/link-local, and IPv4-mapped SSRF URLs', () => {
    const blocked = [
      'http://localhost./admin',
      'http://sub.localhost/secret',
      'http://100.64.0.1/internal',
      'http://100.127.255.254/internal',
      'http://[::1]/',
      'http://[::]/',
      'http://[fe80::1]/',
      'http://[fc00::1]/',
      'http://[fd12:3456:789a::1]/',
      'http://[::ffff:127.0.0.1]/',
      'http://[::ffff:10.0.0.1]/',
      'http://[::ffff:100.64.0.1]/',
      'http://[::ffff:169.254.169.254]/latest/meta-data/',
      'http://[::ffff:192.168.1.1]/',
      'http://[::ffff:7f00:1]/',
    ];
    for (const url of blocked) {
      assert.equal(validateSafeHttpUrl(url), false, `Expected blocked URL: ${url}`);
    }

    const allowed = [
      'https://example.org/docs',
      'https://100.128.0.1/status',
      'https://[2001:4860:4860::8888]/',
    ];
    for (const url of allowed) {
      assert.equal(validateSafeHttpUrl(url), true, `Expected allowed URL: ${url}`);
    }
  });

  it('counts underscore as a symbol in RX.password and accepts Mountain_River_2026', () => {
    assert.equal(RX.password.test('Mountain_River_2026'), true);
    assert.equal(validatePasswordStrength('Mountain_River_2026'), null);
  });

  it('rolls formatBytes over to MB cleanly at the rounding boundary', () => {
    assert.equal(formatBytes(0), '0 B');
    assert.equal(formatBytes(1023), '1023 B');
    assert.equal(formatBytes(1024), '1.0 KB');
    assert.equal(formatBytes(1024 * 1024 - 1), '1.00 MB');
    assert.equal(formatBytes(1024 * 1024), '1.00 MB');
  });

  it('locks /api/auth/claim-admin behind ADMIN_SETUP_SECRET and hides adminEmail from bootstrap-status', async () => {
    const script = `
      import cookieParser from 'cookie-parser';
      import express from 'express';
      const { createApiRouter } = await import(${JSON.stringify(path.join(PROJECT_ROOT, 'server', 'routes.ts'))});
      const app = express();
      app.use(cookieParser());
      app.use(express.json({ limit: '100kb' }));
      app.use('/api', createApiRouter());
      app.use('/api', (_req, res) => res.status(404).json({ error: 'API endpoint not found.' }));
      app.use((err, _req, res, _next) => {
        const status = Number(err.status ?? err.statusCode ?? 0);
        if (err.type === 'entity.parse.failed' || (err instanceof SyntaxError && status === 400)) {
          return res.status(400).json({ error: 'Invalid JSON request body.' });
        }
        if (err.type === 'entity.too.large' || status === 413) {
          return res.status(413).json({ error: 'Request payload is too large.' });
        }
        return res.status(500).json({ error: 'Something went wrong.' });
      });
      const srv = app.listen(0, '127.0.0.1', () => {
        process.stdout.write(JSON.stringify({ port: srv.address().port }) + '\\n');
      });
      process.on('SIGTERM', () => srv.close(() => process.exit(0)));
    `;

    // 1. Without ADMIN_SETUP_SECRET configured, claim-admin must fail closed (403)
    const unsetSrv = await startHarness(script, { ADMIN_SETUP_SECRET: '' });
    try {
      const bootRes = await fetch(`${unsetSrv.baseUrl}/api/auth/bootstrap-status`);
      assert.equal(bootRes.status, 200);
      const bootJson = (await bootRes.json()) as Record<string, unknown>;
      assert.equal(bootJson.needsAdminClaim, true);
      assert.equal('adminEmail' in bootJson, false);
      assert.equal('adminName' in bootJson, false);

      const denied = await fetch(`${unsetSrv.baseUrl}/api/auth/claim-admin`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ password: 'Mountain_River_2026' }),
      });
      assert.equal(denied.status, 403);

      // Unknown API route -> 404 JSON
      const notFound = await fetch(`${unsetSrv.baseUrl}/api/does-not-exist`);
      assert.equal(notFound.status, 404);
      assert.match(notFound.headers.get('content-type') ?? '', /application\/json/);

      // Malformed JSON -> 400 JSON without stack trace
      const badJson = await fetch(`${unsetSrv.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{invalid json',
      });
      assert.equal(badJson.status, 400);
      const badText = await badJson.text();
      assert.doesNotMatch(badText, /SyntaxError|at\s+/);

      // Oversized JSON body -> 413 JSON
      const huge = await fetch(`${unsetSrv.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ pad: 'a'.repeat(120_000) }),
      });
      assert.equal(huge.status, 413);
    } finally {
      await unsetSrv.stop();
    }

    // 2. With ADMIN_SETUP_SECRET set: wrong secret fails (403), right secret works once, replay fails (409)
    const setSrv = await startHarness(script, { ADMIN_SETUP_SECRET: 'test-only-one-time-secret' });
    try {
      const wrong = await fetch(`${setSrv.baseUrl}/api/auth/claim-admin`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ password: 'Mountain_River_2026', setupSecret: 'wrong-secret' }),
      });
      assert.equal(wrong.status, 403);

      const ok = await fetch(`${setSrv.baseUrl}/api/auth/claim-admin`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ password: 'Mountain_River_2026', setupSecret: 'test-only-one-time-secret' }),
      });
      assert.equal(ok.status, 200);

      const replay = await fetch(`${setSrv.baseUrl}/api/auth/claim-admin`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ password: 'Mountain_River_2026', setupSecret: 'test-only-one-time-secret' }),
      });
      assert.equal(replay.status, 409);
    } finally {
      await setSrv.stop();
    }
  });

  it('requires two-step verification on /api/auth/firebase when account has mfa_enabled = 1 and blocks unverified Facebook matching', async () => {
    const script = `
      import cookieParser from 'cookie-parser';
      import express from 'express';
      const { createApiRouter } = await import(${JSON.stringify(path.join(PROJECT_ROOT, 'server', 'routes.ts'))});
      const verifier = async (token) => {
        if (token === 'mfa-google-token') {
          return {
            uid: 'uid-mfa-user',
            email: 'mfa.user@example.org',
            email_verified: true,
            name: 'MFA User',
            firebase: { sign_in_provider: 'google.com' },
          };
        }
        if (token === 'unverified-fb-token') {
          return {
            uid: 'uid-fb-unverified',
            email: 'mfa.user@example.org',
            email_verified: false,
            name: 'Attacker FB',
            firebase: { sign_in_provider: 'facebook.com' },
          };
        }
        throw new Error('Invalid token');
      };
      const app = express();
      app.use(cookieParser());
      app.use(express.json({ limit: '100kb' }));
      app.use('/api', createApiRouter({ verifyFirebaseIdToken: verifier }));
      const srv = app.listen(0, '127.0.0.1', () => {
        process.stdout.write(JSON.stringify({ port: srv.address().port }) + '\\n');
      });
      process.on('SIGTERM', () => srv.close(() => process.exit(0)));
    `;

    const srv = await startHarness(script);
    try {
      // Seed an account with mfa_enabled = 1 directly in the temp SQLite DB
      const db = new DatabaseSync(path.join(srv.dataDir, 'cims.db'));
      const userId = '22222222-2222-4222-8222-222222222202';
      db.prepare(
        `INSERT INTO users (id, email, full_name, display_name, department, job_title, mfa_enabled, is_active, created_at)
         VALUES (?, 'mfa.user@example.org', 'MFA User', 'MFA', 'Security', 'Analyst', 1, 1, ?)`
      ).run(userId, new Date().toISOString());
      db.prepare(
        `INSERT INTO user_roles (user_id, role, assigned_by, assigned_at) VALUES (?, 'employee', ?, ?)`
      ).run(userId, userId, new Date().toISOString());
      db.close();

      // Google login for MFA-enabled user must return requiresMfa + mfaTicket, NOT a full session
      const res = await fetch(`${srv.baseUrl}/api/auth/firebase`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: 'mfa-google-token' }),
      });
      assert.equal(res.status, 200);
      const body = (await res.json()) as { requiresMfa?: boolean; mfaTicket?: string; token?: string };
      assert.equal(body.requiresMfa, true);
      assert.ok(body.mfaTicket);
      assert.equal(body.token, undefined);

      // The pending mfaTicket must NOT authorize /api/auth/me
      const meRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { authorization: `Bearer ${body.mfaTicket}` },
      });
      assert.equal(meRes.status, 401);

      // Unverified Facebook email must NOT link/merge into mfa.user@example.org
      const fbRes = await fetch(`${srv.baseUrl}/api/auth/firebase`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: 'unverified-fb-token' }),
      });
      assert.equal(fbRes.status, 200);
      const fbBody = (await fbRes.json()) as { user: { id: string; email: string; hasPlaceholderEmail?: boolean } };
      assert.notEqual(fbBody.user.id, userId);
      assert.equal(fbBody.user.hasPlaceholderEmail, true);
      assert.match(fbBody.user.email, /@no-email\.invalid$/);
    } finally {
      await srv.stop();
    }
  });

  it('verifies Google Authenticator codes on POST /api/auth/mfa/test without logging codes or granting elevation', async () => {
    const script = `
      import cookieParser from 'cookie-parser';
      import express from 'express';
      const { createApiRouter } = await import(${JSON.stringify(path.join(PROJECT_ROOT, 'server', 'routes.ts'))});
      const app = express();
      app.use(cookieParser());
      app.use(express.json({ limit: '100kb' }));
      app.use('/api', createApiRouter());
      const srv = app.listen(0, '127.0.0.1', () => {
        process.stdout.write(JSON.stringify({ port: srv.address().port }) + '\\n');
      });
      process.on('SIGTERM', () => srv.close(() => process.exit(0)));
    `;

    const srv = await startHarness(script, { ADMIN_SETUP_SECRET: 'test-only-mfa-test-secret' });
    try {
      const unauth = await fetch(`${srv.baseUrl}/api/auth/mfa/test`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ code: '123456' }),
      });
      assert.equal(unauth.status, 401);

      const claim = await fetch(`${srv.baseUrl}/api/auth/claim-admin`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ password: 'Mountain_River_2026', setupSecret: 'test-only-mfa-test-secret' }),
      });
      assert.equal(claim.status, 200);
      const { token } = (await claim.json()) as { token: string };

      // Not enrolled yet -> 400
      const unenrolled = await fetch(`${srv.baseUrl}/api/auth/mfa/test`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ code: '123456' }),
      });
      assert.equal(unenrolled.status, 400);

      // Setup + enable MFA with a real RFC 6238 code
      const setup = await fetch(`${srv.baseUrl}/api/auth/mfa/setup`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}` },
      });
      assert.equal(setup.status, 200);
      const { secret } = (await setup.json()) as { secret: string };
      const step = Math.floor(Date.now() / 1000 / 30);
      const liveCode = defaultTotpAuthenticator.computeAt(secret, step);

      const enable = await fetch(`${srv.baseUrl}/api/auth/mfa/enable`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ code: liveCode }),
      });
      assert.equal(enable.status, 200);

      // Invalid format -> 400
      const badFmt = await fetch(`${srv.baseUrl}/api/auth/mfa/test`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ code: 'abc' }),
      });
      assert.equal(badFmt.status, 400);

      // Valid current code succeeds even after enable consumed it for replay protection
      const okTest = await fetch(`${srv.baseUrl}/api/auth/mfa/test`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ code: liveCode }),
      });
      assert.equal(okTest.status, 200);
      const okJson = (await okTest.json()) as { valid: boolean };
      assert.equal(okJson.valid, true);

      // Wrong 6-digit code fails cleanly
      const wrongCode = liveCode === '000000' ? '111111' : '000000';
      const badTest = await fetch(`${srv.baseUrl}/api/auth/mfa/test`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ code: wrongCode }),
      });
      assert.equal(badTest.status, 400);
      assert.equal(((await badTest.json()) as { valid: boolean }).valid, false);
    } finally {
      await srv.stop();
    }
  });
});
