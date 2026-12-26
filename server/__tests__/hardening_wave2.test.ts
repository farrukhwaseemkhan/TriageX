import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { SqliteRateLimiter } from '../db.ts';
import { buildBilingualEmail, EmailOutboxService, type MailSender, SmtpClient } from '../mailer.ts';
import {
  isPlaceholderEmail,
  validatePasswordStrength,
} from '../../src/shared/validation.ts';

function startMockSmtpServer(opts?: { rejectAuth?: boolean }): Promise<{
  port: number;
  receivedData: string[];
  close: () => Promise<void>;
}> {
  const receivedData: string[] = [];
  const server = net.createServer((socket) => {
    socket.on('error', () => {});
    socket.setEncoding('utf8');
    let inData = false;
    let dataBuf = '';
    let lineBuf = '';
    socket.write('220 mock.local ESMTP ready\r\n');

    socket.on('data', (chunk: string) => {
      lineBuf += chunk;
      while (true) {
        const idx = lineBuf.indexOf('\r\n');
        if (idx === -1) break;
        const line = lineBuf.slice(0, idx);
        lineBuf = lineBuf.slice(idx + 2);

        if (inData) {
          if (line === '.') {
            inData = false;
            receivedData.push(dataBuf);
            dataBuf = '';
            socket.write('250 2.0.0 OK queued\r\n');
          } else {
            dataBuf += line + '\n';
          }
          continue;
        }

        const upper = line.toUpperCase();
        if (upper.startsWith('EHLO')) {
          socket.write('250-mock.local\r\n250 AUTH PLAIN\r\n');
        } else if (upper.startsWith('AUTH PLAIN')) {
          if (opts?.rejectAuth) {
            socket.write('535 5.7.8 Authentication credentials invalid\r\n');
          } else {
            socket.write('235 2.7.0 Authentication successful\r\n');
          }
        } else if (upper.startsWith('MAIL FROM:')) {
          socket.write('250 2.1.0 OK\r\n');
        } else if (upper.startsWith('RCPT TO:')) {
          socket.write('250 2.1.5 OK\r\n');
        } else if (upper === 'DATA') {
          inData = true;
          socket.write('354 Start mail input; end with <CRLF>.<CRLF>\r\n');
        } else if (upper === 'QUIT') {
          socket.write('221 Bye\r\n');
          socket.end();
        } else {
          socket.write('250 OK\r\n');
        }
      }
    });
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as net.AddressInfo;
      resolve({
        port: addr.port,
        receivedData,
        close: () => new Promise<void>((res) => server.close(() => res())),
      });
    });
  });
}

describe('Hardening Wave 2', () => {
  it('enforces NIST SP 800-63B-4 15-character passphrase policy (8+ with MFA)', () => {
    assert.ok(validatePasswordStrength('fourteen123456') !== null, '14 chars without MFA must fail');
    assert.equal(validatePasswordStrength('calm morning river tea'), null, '15+ chars with spaces must pass');
    assert.equal(validatePasswordStrength('forest harbor evening breeze'), null, 'Multi-word passphrase 15+ chars must pass');
    assert.equal(validatePasswordStrength('shortok!', undefined, { mfaEnabled: true }), null, '8 chars with MFA must pass');
    assert.ok(validatePasswordStrength('7chars!', undefined, { mfaEnabled: true }) !== null, '7 chars even with MFA must fail');
    assert.ok(validatePasswordStrength('aaaaaaaaaaaaaaaa') !== null, 'Repeated single character must fail');
    assert.ok(validatePasswordStrength('password12345678') !== null, 'Common breached passphrase must fail');
    assert.ok(validatePasswordStrength('ranafarrukh secret 2026', 'ranafarrukh@example.org') !== null, 'Must reject email local part');
  });

  it('detects placeholder @no-email.invalid addresses', () => {
    assert.equal(isPlaceholderEmail('uid123@no-email.invalid'), true);
    assert.equal(isPlaceholderEmail('user@company.example'), false);
  });

  it('persists SQLite rate limits across database reopen/restart', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cims-rl-'));
    const dbPath = path.join(tmpDir, 'rl.db');
    try {
      const db1 = new DatabaseSync(dbPath);
      const limiter1 = new SqliteRateLimiter(db1);
      assert.equal(limiter1.check('login:ip1', 2, 60_000, 1_000).allowed, true);
      assert.equal(limiter1.check('login:ip1', 2, 60_000, 2_000).allowed, true);
      assert.equal(limiter1.check('login:ip1', 2, 60_000, 3_000).allowed, false);
      db1.close();

      // Reopen simulating server restart: counter must NOT reset
      const db2 = new DatabaseSync(dbPath);
      const limiter2 = new SqliteRateLimiter(db2);
      const blocked = limiter2.check('login:ip1', 2, 60_000, 4_000);
      assert.equal(blocked.allowed, false);
      // After window expires, requests are allowed again
      const afterWindow = limiter2.check('login:ip1', 2, 60_000, 62_000);
      assert.equal(afterWindow.allowed, true);
      db2.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('escapes HTML, retries with backoff, marks failed, redacts sent bodies, and omits bodies when SMTP is unconfigured', async () => {
    const db = new DatabaseSync(':memory:');
    try {
      // 1. HTML escaping in email template (English only)
      const built = buildBilingualEmail({
        toEmail: 'alice@example.org',
        subject: 'Alert',
        templateKind: 'otp',
        headingEn: 'Code <script>alert(1)</script>',
        bodyEn: 'Your <b>code</b> is ready.',
      });
      assert.equal(built.htmlBody.includes('<script>'), false);
      assert.equal(built.htmlBody.includes('&lt;script&gt;'), true);
      assert.equal(built.htmlBody.includes('dir="rtl"'), false);

      // 2. Unconfigured SMTP must omit message bodies from SQLite
      const unconfiguredSender: MailSender = {
        isConfigured: () => false,
        getPublicStatus: () => ({ configured: false, host: null, port: null, secure: false, fromSet: false }),
        send: async () => { throw new Error('Should not be called'); },
      };
      const outboxUnconf = new EmailOutboxService(db, unconfiguredSender);
      const enqUnconf = outboxUnconf.enqueue({
        toEmail: 'bob@example.org',
        subject: 'Verify login',
        templateKind: 'otp',
        headingEn: 'OTP',
        bodyEn: 'Secret code 987654',
      });
      const unconfRow = db.prepare('SELECT html_body, text_body FROM email_outbox WHERE id = ?').get(enqUnconf.id) as {
        html_body: string | null;
        text_body: string | null;
      };
      assert.equal(unconfRow.html_body, null);
      assert.equal(unconfRow.text_body, null);

      // 3. Configured sender: fail -> retry backoff -> eventually sent -> bodies redacted
      let calls = 0;
      const flakySender: MailSender = {
        isConfigured: () => true,
        getPublicStatus: () => ({ configured: true, host: '127.0.0.1', port: 2525, secure: false, fromSet: true }),
        send: async () => {
          calls += 1;
          if (calls === 1) throw new Error('Temporary SMTP failure');
        },
      };
      const outbox = new EmailOutboxService(db, flakySender);
      const enq = outbox.enqueue({
        toEmail: 'carol@example.org',
        subject: 'One-time code',
        templateKind: 'otp',
        headingEn: 'Verification',
        bodyEn: 'Code 654321',
      });

      const t0 = Date.now();
      const firstRun = await outbox.processDue(5, t0);
      assert.deepEqual(firstRun, { sent: 0, retried: 1, failed: 0 });
      const afterFail = db.prepare('SELECT status, attempts, next_attempt_at FROM email_outbox WHERE id = ?').get(enq.id) as {
        status: string;
        attempts: number;
        next_attempt_at: string;
      };
      assert.equal(afterFail.status, 'queued');
      assert.equal(afterFail.attempts, 1);
      assert.ok(Date.parse(afterFail.next_attempt_at) >= t0 + 29_000, 'Expected >=30s backoff');

      // Too early: nothing sent
      const earlyRun = await outbox.processDue(5, t0 + 5_000);
      assert.deepEqual(earlyRun, { sent: 0, retried: 0, failed: 0 });

      // After backoff: succeeds and redacts bodies
      const secondRun = await outbox.processDue(5, t0 + 35_000);
      assert.deepEqual(secondRun, { sent: 1, retried: 0, failed: 0 });
      const afterSent = db.prepare('SELECT status, html_body, text_body, sent_at FROM email_outbox WHERE id = ?').get(enq.id) as {
        status: string;
        html_body: string | null;
        text_body: string | null;
        sent_at: string | null;
      };
      assert.equal(afterSent.status, 'sent');
      assert.equal(afterSent.html_body, null);
      assert.equal(afterSent.text_body, null);
      assert.ok(afterSent.sent_at);

      // 4. Exhausted attempts -> marked failed & body redacted
      const alwaysFail: MailSender = {
        isConfigured: () => true,
        getPublicStatus: () => ({ configured: true, host: '127.0.0.1', port: 2525, secure: false, fromSet: true }),
        send: async () => { throw new Error('Permanent error'); },
      };
      const failOutbox = new EmailOutboxService(db, alwaysFail);
      const failEnq = failOutbox.enqueue({
        toEmail: 'dave@example.org',
        subject: 'Fail test',
        templateKind: 'general',
        headingEn: 'Hi',
        bodyEn: 'Sensitive token XYZ',
      });
      let nowMs = Date.now();
      for (let i = 0; i < 5; i++) {
        await failOutbox.processDue(5, nowMs);
        nowMs += 3 * 3600_000;
      }
      const failRow = db.prepare('SELECT status, attempts, html_body, text_body FROM email_outbox WHERE id = ?').get(failEnq.id) as {
        status: string;
        attempts: number;
        html_body: string | null;
        text_body: string | null;
      };
      assert.equal(failRow.status, 'failed');
      assert.equal(failRow.attempts, 5);
      assert.equal(failRow.html_body, null);
      assert.equal(failRow.text_body, null);

      // Status summary must never return bodies
      for (const item of failOutbox.listStatusSummary(10)) {
        assert.equal('html_body' in item, false);
        assert.equal('text_body' in item, false);
      }
    } finally {
      db.close();
    }
  });

  it('delivers and rejects wrong credentials against a local mock SMTP server', async () => {
    const okSmtp = await startMockSmtpServer();
    const badSmtp = await startMockSmtpServer({ rejectAuth: true });
    try {
      const client = new SmtpClient({
        host: '127.0.0.1',
        port: okSmtp.port,
        secure: false,
        user: 'noreply@example.org',
        pass: 'test-only-smtp-pass',
        from: 'noreply@example.org',
        timeoutMs: 3000,
      });
      await client.send({
        to: 'user@example.org',
        subject: 'Mock SMTP delivery',
        textBody: 'Plain text body',
        htmlBody: '<p>Hello</p>',
      });
      assert.equal(okSmtp.receivedData.length, 1);
      assert.match(okSmtp.receivedData[0] ?? '', /Subject: Mock SMTP delivery/);

      const badClient = new SmtpClient({
        host: '127.0.0.1',
        port: badSmtp.port,
        secure: false,
        user: 'noreply@example.org',
        pass: 'wrong-pass',
        from: 'noreply@example.org',
        timeoutMs: 3000,
      });
      await assert.rejects(() =>
        badClient.send({
          to: 'user@example.org',
          subject: 'Should fail',
          textBody: 'Text',
          htmlBody: '<p>Text</p>',
        })
      );
    } finally {
      await okSmtp.close();
      await badSmtp.close();
    }
  });
});
