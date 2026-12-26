import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { PROJECT_ROOT } from '../security.ts';

const HARNESS = `
import cookieParser from 'cookie-parser';
import express from 'express';
const { createApiRouter } = await import(${JSON.stringify(path.join(PROJECT_ROOT, 'server', 'routes.ts'))});

const app = express();
app.use(cookieParser());
app.use(express.json({ limit: '1mb' }));
app.use('/api', createApiRouter());

const srv = app.listen(0, '127.0.0.1', () => {
  process.stdout.write(JSON.stringify({ port: srv.address().port }) + '\\n');
});
process.on('SIGTERM', () => srv.close(() => process.exit(0)));
`;

async function startTempServer(): Promise<{ baseUrl: string; stop: () => Promise<void>; tmpRoot: string }> {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cims-authz-'));
  const child: ChildProcess = spawn(
    process.execPath,
    ['--import', 'tsx', '--input-type=module', '-e', HARNESS],
    {
      cwd: PROJECT_ROOT,
      env: {
        ...process.env,
        CIMS_DATA_DIR: path.join(tmpRoot, 'data'),
        CIMS_EVIDENCE_DIR: path.join(tmpRoot, 'evidence'),
        NODE_ENV: 'test',
        ENABLE_DEMO_OUTBOX: 'false',
        ADMIN_SETUP_SECRET: 'test-only-authz-setup-secret',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );

  const port = await new Promise<number>((resolve, reject) => {
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`Timeout starting temp server: ${stderr}`));
    }, 10_000);
    child.stdout?.on('data', (chunk: Buffer) => {
      for (const line of chunk.toString('utf8').split('\n')) {
        if (!line.trim()) continue;
        try {
          const parsed = JSON.parse(line) as { port?: number };
          if (typeof parsed.port === 'number') {
            clearTimeout(timer);
            resolve(parsed.port);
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

  return {
    baseUrl: `http://127.0.0.1:${port}`,
    tmpRoot,
    stop: async () => {
      if (child.exitCode === null) {
        await new Promise<void>((resolve) => {
          child.once('exit', () => resolve());
          child.kill('SIGTERM');
          setTimeout(() => {
            if (child.exitCode === null) child.kill('SIGKILL');
            resolve();
          }, 3000).unref();
        });
      }
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    },
  };
}

function assertSafeErrorBody(text: string) {
  assert.doesNotMatch(text, /\bat\s+[A-Za-z0-9_$.]+\s*\(/, 'Error response must not expose stack traces');
  assert.doesNotMatch(text, /SELECT\s+\*|INSERT\s+INTO|UPDATE\s+users/i, 'Error response must not expose SQL');
}

describe('Server route authorization & input validation matrix', () => {
  it('denies signed-out, wrong-role, cross-user record access, and invalid inputs cleanly', async () => {
    const srv = await startTempServer();
    try {
      // 1. Signed-out checks (must all return 401)
      const protectedChecks: Array<[string, string, unknown?]> = [
        ['GET', '/api/auth/me'],
        ['PATCH', '/api/profile', { displayName: 'Nope' }],
        ['GET', '/api/auth/sessions'],
        ['GET', '/api/dashboard'],
        ['GET', '/api/incidents'],
        ['GET', '/api/notifications'],
        ['GET', '/api/audit'],
        ['GET', '/api/admin/users'],
        ['GET', '/api/admin/policies'],
        ['GET', '/api/admin/outbox/status'],
        ['POST', '/api/auth/mfa/test', { code: '123456' }],
        ['GET', '/api/secops/status'],
      ];
      for (const [method, url, body] of protectedChecks) {
        const res = await fetch(`${srv.baseUrl}${url}`, {
          method,
          headers: body ? { 'content-type': 'application/json' } : undefined,
          body: body ? JSON.stringify(body) : undefined,
        });
        assert.equal(res.status, 401, `Expected 401 for signed-out ${method} ${url}, got ${res.status}`);
        assertSafeErrorBody(await res.text());
      }

      // 2. Claim admin & register two standard employee accounts
      const claimRes = await fetch(`${srv.baseUrl}/api/auth/claim-admin`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          password: 'Admin#StrongPass2026!',
          setupSecret: 'test-only-authz-setup-secret',
          applyToDemoUsers: false,
        }),
      });
      assert.equal(claimRes.status, 200);
      const { token: adminToken } = (await claimRes.json()) as { token: string };

      const registerAndLogin = async (email: string, fullName: string) => {
        const regRes = await fetch(`${srv.baseUrl}/api/auth/register`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            email,
            password: 'User#StrongPass2026!',
            fullName,
            accountType: 'employee',
          }),
        });
        assert.equal(regRes.status, 200);
        const loginRes = await fetch(`${srv.baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ email, password: 'User#StrongPass2026!' }),
        });
        assert.equal(loginRes.status, 200);
        return (await loginRes.json()) as { token: string; user: { id: string } };
      };

      const empA = await registerAndLogin('emp.alpha@example.org', 'Alpha User');
      const empB = await registerAndLogin('emp.beta@example.org', 'Beta User');

      // 3. Wrong-role checks: standard employee denied admin & audit endpoints
      const empForbidden: Array<[string, string, unknown?]> = [
        ['GET', '/api/admin/users'],
        ['GET', '/api/admin/policies'],
        ['GET', '/api/admin/outbox/status'],
        ['GET', '/api/audit'],
        ['POST', `/api/admin/users/${empB.user.id}/email`, { email: 'hijack@example.org', reason: 'Attempted unauthorized change.' }],
        ['POST', `/api/admin/users/${empB.user.id}/password`, { password: 'New#StrongPass2026!', reason: 'Attempted unauthorized change.' }],
      ];
      for (const [method, url, body] of empForbidden) {
        const res = await fetch(`${srv.baseUrl}${url}`, {
          method,
          headers: {
            authorization: `Bearer ${empA.token}`,
            ...(body ? { 'content-type': 'application/json' } : {}),
          },
          body: body ? JSON.stringify(body) : undefined,
        });
        assert.equal(res.status, 403, `Expected 403 for employee ${method} ${url}, got ${res.status}`);
        assertSafeErrorBody(await res.text());
      }

      // 4. Cross-user record access: Employee A creates a confidential incident; Employee B must be denied
      const createIncRes = await fetch(`${srv.baseUrl}/api/incidents`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${empA.token}`,
        },
        body: JSON.stringify({
          title: 'Suspicious login from unknown workstation',
          description: 'Multiple unexpected sign-in alerts occurred on the finance jump host outside normal hours.',
          category: 'unauthorized_access',
          affectedAsset: 'FIN-JUMP-01',
          discoveryTime: new Date().toISOString(),
          isConfidential: true,
        }),
      });
      assert.equal(createIncRes.status, 201);
      const createdInc = (await createIncRes.json()) as { incident?: { id: string }; id?: string };
      const incidentId = createdInc.incident?.id ?? createdInc.id;
      assert.ok(incidentId, 'Expected created incident ID');

      const empBReadInc = await fetch(`${srv.baseUrl}/api/incidents/${incidentId}`, {
        headers: { authorization: `Bearer ${empB.token}` },
      });
      assert.ok(
        empBReadInc.status === 403 || empBReadInc.status === 404,
        `Expected 403/404 for cross-user incident read, got ${empBReadInc.status}`
      );
      assertSafeErrorBody(await empBReadInc.text());

      // Employee B cannot triage Employee A's incident
      const empBTriage = await fetch(`${srv.baseUrl}/api/incidents/${incidentId}/triage`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${empB.token}`,
        },
        body: JSON.stringify({
          category: 'unauthorized_access',
          severity: 'high',
          reason: 'Unauthorized triage attempt by peer.',
        }),
      });
      assert.equal(empBTriage.status, 403);

      // Employee B cannot revoke Employee A's session
      const empASessionsRes = await fetch(`${srv.baseUrl}/api/auth/sessions`, {
        headers: { authorization: `Bearer ${empA.token}` },
      });
      assert.equal(empASessionsRes.status, 200);
      const empASessions = (await empASessionsRes.json()) as { sessions: Array<{ id: string }> };
      const sessionIdA = empASessions.sessions[0]?.id;
      assert.ok(sessionIdA);

      const empBRevokeA = await fetch(`${srv.baseUrl}/api/auth/sessions/${sessionIdA}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${empB.token}` },
      });
      assert.ok(empBRevokeA.status === 403 || empBRevokeA.status === 404);

      // Employee A session still works after cross-user revoke attempt
      const empAStillActive = await fetch(`${srv.baseUrl}/api/auth/me`, {
        headers: { authorization: `Bearer ${empA.token}` },
      });
      assert.equal(empAStillActive.status, 200);

      // Admin can still access admin users and email delivery queue status (metadata only)
      const adminUsersRes = await fetch(`${srv.baseUrl}/api/admin/users`, {
        headers: { authorization: `Bearer ${adminToken}` },
      });
      assert.equal(adminUsersRes.status, 200);

      const adminOutboxRes = await fetch(`${srv.baseUrl}/api/admin/outbox/status`, {
        headers: { authorization: `Bearer ${adminToken}` },
      });
      assert.equal(adminOutboxRes.status, 200);
      const outboxJson = (await adminOutboxRes.json()) as { smtp: { configured: boolean }; items: Array<Record<string, unknown>> };
      assert.equal(typeof outboxJson.smtp.configured, 'boolean');
      for (const item of outboxJson.items) {
        assert.equal('html_body' in item, false);
        assert.equal('text_body' in item, false);
      }

      // 5. Invalid input checks (must return 400 with safe error body)
      const invalidCases: Array<[string, string, Record<string, unknown>, string?]> = [
        ['POST', '/api/auth/register', { email: 'two..dots@example.org', password: 'User#StrongPass2026!', fullName: 'Test User' }],
        ['POST', '/api/auth/register', { email: 'weak@example.org', password: 'short', fullName: 'Test User' }],
        ['POST', '/api/auth/register', { email: 'extra@example.org', password: 'User#StrongPass2026!', fullName: 'Test User', isAdmin: true }],
        ['PATCH', '/api/profile', { displayName: 'OkName', unexpectedField: 'blocked' }, empA.token],
        ['POST', '/api/incidents', {
          title: '<script>alert(1)</script>',
          description: 'Short valid description for testing script tag rejection.',
          category: 'malware',
          affectedAsset: 'HOST-01',
          discoveryTime: new Date().toISOString(),
        }, empA.token],
      ];
      for (const [method, url, body, token] of invalidCases) {
        const res = await fetch(`${srv.baseUrl}${url}`, {
          method,
          headers: {
            'content-type': 'application/json',
            ...(token ? { authorization: `Bearer ${token}` } : {}),
          },
          body: JSON.stringify(body),
        });
        assert.equal(res.status, 400, `Expected 400 for invalid ${method} ${url}, got ${res.status}`);
        assertSafeErrorBody(await res.text());
      }
    } finally {
      await srv.stop();
    }
  });
});
