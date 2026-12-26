import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { RX, emailSchema } from '../../src/shared/validation.ts';
import { PROJECT_ROOT } from '../security.ts';

const VALID_PNG_BYTES = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
  0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41,
  0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00,
  0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
  0x42, 0x60, 0x82,
]);

const SERVER_HARNESS_CODE = `
import cookieParser from 'cookie-parser';
import express from 'express';
if (process.env.TEST_CHDIR) {
  process.chdir(process.env.TEST_CHDIR);
}
const { createApiRouter } = await import(${JSON.stringify(path.join(PROJECT_ROOT, 'server', 'routes.ts'))});

const app = express();
app.use(cookieParser());
app.use(express.json({ limit: '4mb' }));
app.use('/api', createApiRouter());

const srv = app.listen(0, '127.0.0.1', () => {
  const addr = srv.address();
  process.stdout.write(JSON.stringify({ port: addr.port }) + '\\n');
});

process.on('SIGTERM', () => {
  srv.close(() => process.exit(0));
});
`;

async function startTempApiServer(envOverrides: Record<string, string>, chdirTo?: string): Promise<{
  baseUrl: string;
  stop: () => Promise<void>;
}> {
  const child: ChildProcess = spawn(
    process.execPath,
    ['--import', 'tsx', '--input-type=module', '-e', SERVER_HARNESS_CODE],
    {
      cwd: PROJECT_ROOT,
      env: {
        ...process.env,
        ...envOverrides,
        ...(chdirTo ? { TEST_CHDIR: chdirTo } : {}),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );

  const port = await new Promise<number>((resolve, reject) => {
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`Timed out waiting for temp API server. stderr: ${stderr}`));
    }, 10_000);

    child.stdout?.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      for (const line of text.split('\n')) {
        if (!line.trim()) continue;
        try {
          const parsed = JSON.parse(line) as { port?: number };
          if (typeof parsed.port === 'number') {
            clearTimeout(timer);
            resolve(parsed.port);
            return;
          }
        } catch {
          // ignore non-JSON stdout
        }
      }
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });

    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Temp API server exited early with code ${code}. stderr: ${stderr}`));
    });
  });

  return {
    baseUrl: `http://127.0.0.1:${port}`,
    stop: async () => {
      if (child.exitCode !== null) return;
      await new Promise<void>((resolve) => {
        child.once('exit', () => resolve());
        child.kill('SIGTERM');
        setTimeout(() => {
          if (child.exitCode === null) child.kill('SIGKILL');
          resolve();
        }, 3000).unref();
      });
    },
  };
}

describe('Profile persistence across server restarts & auth hardening', () => {
  it('anchors DATA_DIR and AVATAR_DIR to project root regardless of process.cwd()', async () => {
    const script = `
      process.chdir(${JSON.stringify(os.tmpdir())});
      const { DATA_DIR, EVIDENCE_DIR } = await import(${JSON.stringify(path.join(PROJECT_ROOT, 'server', 'security.ts'))});
      const { AVATAR_DIR } = await import(${JSON.stringify(path.join(PROJECT_ROOT, 'server', 'hardening.ts'))});
      console.log(JSON.stringify({ DATA_DIR, EVIDENCE_DIR, AVATAR_DIR, cwd: process.cwd() }));
    `;
    const child = spawn(
      process.execPath,
      ['--import', 'tsx', '--input-type=module', '-e', script],
      {
        cwd: PROJECT_ROOT,
        env: {
          ...process.env,
          CIMS_DATA_DIR: '',
          CIMS_EVIDENCE_DIR: '',
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      }
    );

    const out = await new Promise<string>((resolve, reject) => {
      let stdout = '';
      let stderr = '';
      child.stdout?.on('data', (c: Buffer) => { stdout += c.toString('utf8'); });
      child.stderr?.on('data', (c: Buffer) => { stderr += c.toString('utf8'); });
      child.on('exit', (code) => {
        if (code === 0) resolve(stdout.trim());
        else reject(new Error(`Exited ${code}: ${stderr}`));
      });
    });

    const resolved = JSON.parse(out) as { DATA_DIR: string; EVIDENCE_DIR: string; AVATAR_DIR: string };
    assert.equal(resolved.DATA_DIR, path.join(PROJECT_ROOT, 'data'));
    assert.equal(resolved.AVATAR_DIR, path.join(PROJECT_ROOT, 'data', 'avatars'));
    assert.equal(resolved.EVIDENCE_DIR, path.join(PROJECT_ROOT, 'storage', 'evidence'));
  });

  it('persists profile fields, theme, privacy, avatar, and session across a full server restart', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cims-persist-'));
    const dataDir = path.join(tmpRoot, 'data');
    const evidenceDir = path.join(tmpRoot, 'evidence');
    const env = {
      CIMS_DATA_DIR: dataDir,
      CIMS_EVIDENCE_DIR: evidenceDir,
      NODE_ENV: 'test',
      ENABLE_DEMO_OUTBOX: 'false',
      ADMIN_SETUP_SECRET: 'test-only-setup-secret-1',
    };

    let srv1: Awaited<ReturnType<typeof startTempApiServer>> | null = null;
    let srv2: Awaited<ReturnType<typeof startTempApiServer>> | null = null;
    try {
      srv1 = await startTempApiServer(env, os.tmpdir());

      // 1. Claim admin workspace with strong passphrase and one-time setup secret
      const claimRes = await fetch(`${srv1.baseUrl}/api/auth/claim-admin`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          password: 'Test#StrongPass2026!',
          setupSecret: 'test-only-setup-secret-1',
          applyToDemoUsers: false,
        }),
      });
      assert.equal(claimRes.status, 200);
      const claimBody = (await claimRes.json()) as { token: string; user: { id: string } };
      const token = claimBody.token;
      assert.ok(token.length > 10);

      // 2. Update profile fields + theme + notification prefs
      const patchRes = await fetch(`${srv1.baseUrl}/api/profile`, {
        method: 'PATCH',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          fullName: 'Farrukh Admin Test',
          displayName: 'Farrukh',
          department: 'Security Operations',
          jobTitle: 'Lead Admin',
          themePref: 'dark',
          notificationPref: { email: true, inApp: true },
        }),
      });
      assert.equal(patchRes.status, 200);

      // 3. Update privacy prefs
      const privacyRes = await fetch(`${srv1.baseUrl}/api/profile/privacy`, {
        method: 'PATCH',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          profileVisibility: 'team',
          hideEmailFromDirectory: false,
          hideOnlineStatus: false,
          readReceipts: false,
          chatRetentionDays: 90,
          appLockMinutes: 30,
        }),
      });
      assert.equal(privacyRes.status, 200);

      // 4. Upload avatar PNG
      const avatarRes = await fetch(`${srv1.baseUrl}/api/auth/profile/avatar`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          fileName: 'profile.png',
          mimeType: 'image/png',
          contentBase64: VALID_PNG_BYTES.toString('base64'),
        }),
      });
      assert.equal(avatarRes.status, 201);
      const { avatarUrl } = (await avatarRes.json()) as { avatarUrl: string };
      assert.match(avatarUrl, /^\/api\/avatars\/[0-9a-f-]{36}\.png$/i);

      // 5. Restart server cleanly against the SAME dataDir
      await srv1.stop();
      srv1 = null;
      srv2 = await startTempApiServer(env, os.tmpdir());

      // 6. Session token survives restart and /api/auth/me returns ALL updated profile data & avatar
      const meRes = await fetch(`${srv2.baseUrl}/api/auth/me`, {
        headers: { authorization: `Bearer ${token}` },
      });
      assert.equal(meRes.status, 200);
      const { user } = (await meRes.json()) as {
        user: {
          fullName: string;
          displayName: string;
          department: string;
          jobTitle: string;
          themePref: string;
          avatarUrl: string | null;
          notificationPref: { email: boolean; inApp: boolean };
          privacyPrefs: { profileVisibility: string; chatRetentionDays: number };
        };
      };
      assert.equal(user.fullName, 'Farrukh Admin Test');
      assert.equal(user.displayName, 'Farrukh');
      assert.equal(user.department, 'Security Operations');
      assert.equal(user.jobTitle, 'Lead Admin');
      assert.equal(user.themePref, 'dark');
      assert.equal(user.avatarUrl, avatarUrl);
      assert.deepEqual(user.notificationPref, { email: true, inApp: true });
      assert.equal(user.privacyPrefs.profileVisibility, 'team');
      assert.equal(user.privacyPrefs.chatRetentionDays, 90);

      // 7. Avatar downloads require authentication, and authenticated GET returns exact bytes after restart
      const unauthImgRes = await fetch(`${srv2.baseUrl}${avatarUrl}`);
      assert.equal(unauthImgRes.status, 401);
      const imgRes = await fetch(`${srv2.baseUrl}${avatarUrl}`, {
        headers: { authorization: `Bearer ${token}` },
      });
      assert.equal(imgRes.status, 200);
      assert.equal(imgRes.headers.get('content-type'), 'image/png');
      const imgBuf = Buffer.from(await imgRes.arrayBuffer());
      assert.equal(Buffer.compare(imgBuf, VALID_PNG_BYTES), 0);

      // 8. Re-verify direct SQLite row was not wiped by startup migrations
      const checkDb = new DatabaseSync(path.join(dataDir, 'cims.db'), { readOnly: true });
      const row = checkDb
        .prepare('SELECT full_name, display_name, avatar_url, theme_pref FROM users WHERE id = ?')
        .get('11111111-1111-4111-8111-111111111101') as Record<string, unknown>;
      checkDb.close();
      assert.equal(row.full_name, 'Farrukh Admin Test');
      assert.equal(row.avatar_url, avatarUrl);
      assert.equal(row.theme_pref, 'dark');
    } finally {
      if (srv1) await srv1.stop();
      if (srv2) await srv2.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('disables /api/demo/outbox, suppresses plaintext OTP hints, prevents login enumeration, and ignores applyToDemoUsers in production', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cims-authsec-'));
    const dataDir = path.join(tmpRoot, 'data');
    const evidenceDir = path.join(tmpRoot, 'evidence');
    const srv = await startTempApiServer({
      CIMS_DATA_DIR: dataDir,
      CIMS_EVIDENCE_DIR: evidenceDir,
      NODE_ENV: 'production',
      ENABLE_DEMO_OUTBOX: 'true',
      ADMIN_SETUP_SECRET: 'test-only-setup-secret-prod',
    });

    try {
      // Demo outbox must remain 404 in production even if ENABLE_DEMO_OUTBOX=true
      const outboxRes = await fetch(`${srv.baseUrl}/api/demo/outbox`);
      assert.equal(outboxRes.status, 404);

      // In production, no demo users should be seeded; register/insert one passwordless account to verify applyToDemoUsers is ignored
      const prodDb = new DatabaseSync(path.join(dataDir, 'cims.db'));
      const demoCount = (prodDb.prepare('SELECT COUNT(*) as c FROM users').get() as { c: number }).c;
      assert.equal(demoCount, 1, 'Production empty DB must contain only the single initial admin account');
      prodDb.prepare(
        `INSERT INTO users (id, email, password_hash, full_name, display_name, department, job_title, is_active, email_verified, is_verified_external, mfa_enabled, created_at)
         VALUES ('22222222-2222-4222-8222-222222222202', 'pwless-check@example.invalid', NULL, 'Passwordless Check', 'Check', 'Ops', 'Staff', 1, 1, 0, 0, '2026-01-01T00:00:00Z')`
      ).run();
      prodDb.close();

      // claim-admin in production must ignore applyToDemoUsers: true
      const claimRes = await fetch(`${srv.baseUrl}/api/auth/claim-admin`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          password: 'Prod#StrongPass2026!',
          setupSecret: 'test-only-setup-secret-prod',
          applyToDemoUsers: true,
        }),
      });
      assert.equal(claimRes.status, 200);

      const checkDb = new DatabaseSync(path.join(dataDir, 'cims.db'), { readOnly: true });
      const otherUsersWithPassword = checkDb
        .prepare("SELECT COUNT(*) as c FROM users WHERE id != '11111111-1111-4111-8111-111111111101' AND password_hash IS NOT NULL")
        .get() as { c: number };
      const passwordlessUser = checkDb
        .prepare("SELECT email FROM users WHERE id != '11111111-1111-4111-8111-111111111101' AND password_hash IS NULL LIMIT 1")
        .get() as { email: string } | undefined;
      checkDb.close();

      assert.equal(otherUsersWithPassword.c, 0);
      assert.ok(passwordlessUser?.email);

      // Generic identical 401 for unknown vs passwordless account (no enumeration leak)
      const unknownLogin = await fetch(`${srv.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'does-not-exist@example.org', password: 'WrongPassword#123' }),
      });
      const passwordlessLogin = await fetch(`${srv.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: passwordlessUser.email, password: 'WrongPassword#123' }),
      });
      assert.equal(unknownLogin.status, 401);
      assert.equal(passwordlessLogin.status, 401);
      assert.deepEqual(await unknownLogin.json(), await passwordlessLogin.json());

      // OTP request must NOT persist plaintext otp_demo_hint in production
      const otpRes = await fetch(`${srv.baseUrl}/api/auth/otp/request`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: passwordlessUser.email, purpose: 'login_otp' }),
      });
      assert.equal(otpRes.status, 200);

      const hintDb = new DatabaseSync(path.join(dataDir, 'cims.db'), { readOnly: true });
      const storedHint = hintDb
        .prepare('SELECT otp_demo_hint FROM simulated_emails ORDER BY created_at DESC LIMIT 1')
        .get() as { otp_demo_hint: string | null } | undefined;
      hintDb.close();
      assert.equal(storedHint?.otp_demo_hint ?? null, null);
    } finally {
      await srv.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('enforces email dot rules and allows Unicode combining marks and curly apostrophes in names', () => {
    assert.equal(emailSchema.safeParse('.lead@example.org').success, false);
    assert.equal(emailSchema.safeParse('trail.@example.org').success, false);
    assert.equal(emailSchema.safeParse('two..dots@example.org').success, false);
    assert.equal(emailSchema.safeParse('valid.user@example.org').success, true);

    assert.equal(RX.personName.test('O’Connor'), true);
    assert.equal(RX.personName.test('José\u0301 Khan'), true);
    assert.equal(RX.personName.test('Tariq Al-Mansoor'), true);
  });
});
