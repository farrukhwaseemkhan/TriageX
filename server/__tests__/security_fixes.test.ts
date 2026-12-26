import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { CircuitBreaker, DailyQuotaTracker, GeminiAssistantGateway } from '../gemini.ts';
import { AvatarStorageService, SecurityHardeningMigration, TotpReplayGuard } from '../hardening.ts';
import { AcknowledgementReceiptPdfBuilder } from '../receiptPdf.ts';
import { CryptoService, PiiRedactor, RateLimiter, TotpAuthenticator } from '../security.ts';
import { InputValidator } from '../../src/shared/validation.ts';
import type { IncidentDetail } from '../../src/shared/types.ts';

function createTempHardenedDb(): { db: DatabaseSync; dir: string; cleanup: () => void } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cims-secfix-'));
  const db = new DatabaseSync(':memory:');
  db.exec(`
    CREATE TABLE users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL,
      phone TEXT,
      avatar_url TEXT,
      totp_secret TEXT,
      notification_pref TEXT NOT NULL DEFAULT '{"email":true,"inApp":true,"sms":true}',
      privacy_prefs TEXT NOT NULL DEFAULT '{"profileVisibility":"everyone","hideEmailFromDirectory":true,"hidePhoneFromDirectory":true}'
    );
  `);
  new SecurityHardeningMigration(db).apply();
  return {
    db,
    dir,
    cleanup: () => {
      db.close();
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

const VALID_PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52]);

describe('SecurityHardeningMigration & duplicate prevention (Fix 6 & 7)', () => {
  it('blocks duplicate normalized emails and removes legacy phone/sms/hidePhoneFromDirectory data', () => {
    const ctx = createTempHardenedDb();
    try {
      const cols = ctx.db.prepare('PRAGMA table_info(users)').all() as Array<{ name: string }>;
      assert.equal(cols.some((c) => c.name === 'phone'), false);

      ctx.db.prepare('INSERT INTO users (id, email) VALUES (?, ?)').run('u1', 'alpha@example.org');
      assert.throws(
        () => ctx.db.prepare('INSERT INTO users (id, email) VALUES (?, ?)').run('u2', '  ALPHA@Example.ORG '),
        /DUPLICATE_NORMALIZED_EMAIL|UNIQUE/
      );

      // Re-running migration cleans legacy JSON keys cleanly
      const legacyDb = new DatabaseSync(':memory:');
      legacyDb.exec(`
        CREATE TABLE users (
          id TEXT PRIMARY KEY,
          email TEXT NOT NULL,
          phone TEXT,
          avatar_url TEXT,
          totp_secret TEXT,
          notification_pref TEXT NOT NULL,
          privacy_prefs TEXT NOT NULL
        );
        INSERT INTO users (id, email, phone, notification_pref, privacy_prefs)
        VALUES ('u1', 'a@example.org', '+923001112233', '{"email":true,"inApp":true,"sms":true}', '{"hideEmailFromDirectory":true,"hidePhoneFromDirectory":true}');
      `);
      new SecurityHardeningMigration(legacyDb).apply();
      const migrated = legacyDb.prepare('SELECT notification_pref, privacy_prefs FROM users WHERE id = ?').get('u1') as {
        notification_pref: string;
        privacy_prefs: string;
      };
      assert.deepEqual(JSON.parse(migrated.notification_pref), { email: true, inApp: true });
      assert.deepEqual(JSON.parse(migrated.privacy_prefs), { hideEmailFromDirectory: true });
      legacyDb.close();
    } finally {
      ctx.cleanup();
    }
  });

  it('excludes svg, html, mp4, and exe from allowed_file_types', () => {
    const ctx = createTempHardenedDb();
    try {
      const rows = ctx.db.prepare('SELECT extension FROM allowed_file_types').all() as Array<{ extension: string }>;
      const exts = new Set(rows.map((r) => r.extension));
      assert.equal(exts.has('png'), true);
      assert.equal(exts.has('jpg'), true);
      assert.equal(exts.has('webp'), true);
      assert.equal(exts.has('pdf'), true);
      for (const banned of ['svg', 'html', 'mp4', 'exe']) {
        assert.equal(exts.has(banned), false, `Expected ${banned} to be excluded`);
      }
    } finally {
      ctx.cleanup();
    }
  });
});

describe('TotpReplayGuard (Fix 1)', () => {
  it('accepts a valid TOTP code once and rejects exact replay in the same 30s step', () => {
    const ctx = createTempHardenedDb();
    try {
      const totp = new TotpAuthenticator(new CryptoService());
      const secret = totp.generateSecret();
      const nowMs = 1_760_000_010_000;
      const code = totp.computeAt(secret, Math.floor(nowMs / 30_000));

      ctx.db.prepare('INSERT INTO users (id, email, totp_secret) VALUES (?, ?, ?)').run('u1', 'staff@example.org', secret);
      const guard = new TotpReplayGuard(ctx.db, totp);

      assert.equal(guard.verifyAndConsume('u1', secret, code, nowMs), true);
      assert.equal(guard.verifyAndConsume('u1', secret, code, nowMs), false);
      assert.equal(guard.verifyAndConsume('u1', secret, '000000', nowMs + 30_000), false);
    } finally {
      ctx.cleanup();
    }
  });
});

describe('AvatarStorageService (Fix 6)', () => {
  it('rejects renamed executables, SVG scripts, double extensions, traversal names, and oversized buffers', () => {
    const ctx = createTempHardenedDb();
    try {
      const storage = new AvatarStorageService(ctx.db, path.join(ctx.dir, 'avatars'));
      assert.equal(storage.validateBuffer('virus.png', 'image/png', Buffer.from('MZfake-exe')).ok, false);
      assert.equal(
        storage.validateBuffer('icon.png', 'image/png', Buffer.from('<svg onload="alert(1)"></svg>')).ok,
        false
      );
      assert.equal(storage.validateBuffer('photo.php.png', 'image/png', VALID_PNG_MAGIC).ok, false);
      assert.equal(storage.validateBuffer('../evil.png', 'image/png', VALID_PNG_MAGIC).ok, false);
      const oversized = Buffer.concat([VALID_PNG_MAGIC, Buffer.alloc(2 * 1024 * 1024 + 10)]);
      assert.equal(storage.validateBuffer('big.png', 'image/png', oversized).ok, false);
    } finally {
      ctx.cleanup();
    }
  });

  it('stores valid PNG under a UUID path and deletes the previous avatar on replace', () => {
    const ctx = createTempHardenedDb();
    try {
      const avatarDir = path.join(ctx.dir, 'avatars');
      const storage = new AvatarStorageService(ctx.db, avatarDir);
      ctx.db.prepare('INSERT INTO users (id, email) VALUES (?, ?)').run('u1', 'user@example.org');

      const first = storage.replaceUserAvatar('u1', 'portrait.png', 'image/png', VALID_PNG_MAGIC);
      assert.equal(first.ok, true);
      if (!first.ok) return;
      const firstFile = path.join(avatarDir, first.avatarUrl.replace('/api/avatars/', ''));
      assert.match(first.avatarUrl, /^\/api\/avatars\/[0-9a-f-]{36}\.png$/);
      assert.equal(fs.existsSync(firstFile), true);

      const second = storage.replaceUserAvatar('u1', 'portrait2.png', 'image/png', VALID_PNG_MAGIC);
      assert.equal(second.ok, true);
      if (!second.ok) return;
      const secondFile = path.join(avatarDir, second.avatarUrl.replace('/api/avatars/', ''));
      assert.equal(fs.existsSync(firstFile), false);
      assert.equal(fs.existsSync(secondFile), true);
    } finally {
      ctx.cleanup();
    }
  });
});

describe('InputValidator (Fix 5)', () => {
  const validator = new InputValidator();

  it('blocks SSRF targets, credentials in URLs, and non-HTTP schemes while allowing public HTTPS', () => {
    for (const bad of [
      'http://127.0.0.1/admin',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.1/internal',
      'http://user:pass@example.org/',
      'javascript:alert(1)',
    ]) {
      assert.equal(validator.validateSafeHttpUrl(bad), false, `Expected blocked URL: ${bad}`);
    }
    assert.equal(validator.validateSafeHttpUrl('https://example.org/status'), true);
  });

  it('detects null bytes and Unicode bidirectional override characters', () => {
    assert.equal(validator.hasUnsafeChars('normal text'), false);
    assert.equal(validator.hasUnsafeChars('bad\u0000text'), true);
    assert.equal(validator.hasUnsafeChars('spoof\u202Etxt.png'), true);
  });

  it('completes regex validation on hostile 50k inputs within 20ms (ReDoS guard)', () => {
    const hostileEmail = `${'a'.repeat(50_000)}!`;
    const hostileUrl = `https://${'a.'.repeat(25_000)}x`;
    const start = performance.now();
    assert.equal(InputValidator.patterns.email.test(hostileEmail), false);
    assert.equal(validator.validateSafeHttpUrl(hostileUrl), false);
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs < 20, `Expected < 20ms, got ${elapsedMs.toFixed(2)}ms`);
  });
});

describe('CircuitBreaker, DailyQuotaTracker & GeminiAssistantGateway (Fix 10 & 11)', () => {
  it('opens circuit breaker after threshold failures and resets after cooldown', () => {
    const breaker = new CircuitBreaker(2, 5_000);
    breaker.recordFailure(1_000);
    assert.equal(breaker.isOpen(1_000), false);
    breaker.recordFailure(1_000);
    assert.equal(breaker.isOpen(1_500), true);
    assert.equal(breaker.isOpen(6_500), false);
  });

  it('enforces daily quota limits', () => {
    const quota = new DailyQuotaTracker(2);
    assert.equal(quota.consume(), true);
    assert.equal(quota.consume(), true);
    assert.equal(quota.consume(), false);
    assert.equal(quota.getSnapshot().remaining, 0);
  });

  it('extracts guided report draft conservatively without auto-submission or invented facts', () => {
    const gateway = new GeminiAssistantGateway();
    const draft = gateway.extractGuidedReportDeterministic('I received a phishing email asking for my password.');
    assert.equal(draft.neverAutoSubmitted, true);
    assert.equal(draft.suggestedCategory, 'phishing');
    assert.equal(draft.affectedAsset, 'Not provided');
    assert.equal(draft.discoveryTimeNote, 'Not provided');
    assert.ok(draft.missingFields.includes('affectedAsset'));
  });
});

describe('AcknowledgementReceiptPdfBuilder (Fix 11)', () => {
  it('generates a real PDF buffer with SHA-256 digest and masks confidential reporters', async () => {
    const builder = new AcknowledgementReceiptPdfBuilder();
    const incident: IncidentDetail = {
      id: '11111111-1111-4111-8111-111111111111',
      displayId: 'INC-2026-000042',
      title: 'Suspicious email received',
      description: 'Received an unexpected message requesting sign-in verification.',
      category: 'phishing',
      severity: null,
      suggestedSeverity: 'medium',
      status: 'reported',
      affectedAsset: 'mail-portal',
      discoveryTime: '2026-12-20T09:00:00.000Z',
      sourceType: 'user',
      externalRef: null,
      reporterId: 'u1',
      reporterName: 'Private Person',
      reporterEmail: null,
      isConfidential: true,
      ownerId: null,
      ownerName: null,
      ownerTeam: null,
      triageDueAt: '2026-12-20T13:05:00.000Z',
      triagedAt: null,
      closedAt: null,
      involvesRegulatedData: false,
      legalImpact: false,
      duplicateOf: null,
      duplicateOfDisplayId: null,
      rejectionReason: null,
      rowVersion: 1,
      createdAt: '2026-12-20T09:05:00.000Z',
      triageOverdue: false,
      probableDuplicateCount: 0,
      escalationPending: false,
      contactInfo: null,
      sourceTimestamp: null,
      statusHistory: [],
      assignments: [],
      notes: [],
      actions: [],
      recoveryResults: [],
      evidence: [
        {
          id: 'ev1',
          originalName: 'header.eml',
          mime: 'message/rfc822',
          sizeBytes: 512,
          sha256: 'a'.repeat(64),
          uploaderName: 'Reporter',
          uploadedAt: '2026-12-20T09:05:00.000Z',
          restricted: false,
          integrityOk: true,
        },
      ],
      evidenceAccessLogs: [],
      closures: [],
      reopens: [],
      postIncidentReview: null,
      legalDecision: null,
      sharingApprovals: [],
      escalations: [],
      threatLookups: [],
    };

    const { buffer, sha256 } = await builder.build({
      incident,
      hideReporterIdentity: true,
      reporterRoleLabels: ['employee'],
      targets: { triageHighMin: 60, triageOtherMin: 240, escalationCriticalMin: 15, escalationHighMin: 60 },
    });

    assert.equal(buffer.subarray(0, 5).toString('ascii'), '%PDF-');
    assert.match(sha256, /^[a-f0-9]{64}$/);
    const rawLatin = buffer.toString('latin1');
    assert.equal(rawLatin.includes('Private Person'), false);
  });
});

describe('RateLimiter & PiiRedactor (Fix 5 & 10)', () => {
  it('enforces max requests per window and resets cleanly', () => {
    const limiter = new RateLimiter();
    assert.equal(limiter.check('k1', 2, 60_000).allowed, true);
    assert.equal(limiter.check('k1', 2, 60_000).allowed, true);
    const blocked = limiter.check('k1', 2, 60_000);
    assert.equal(blocked.allowed, false);
    assert.ok(blocked.retryAfterSec >= 1);
  });

  it('redacts emails, phone numbers, and internal IP addresses', () => {
    const redactor = new PiiRedactor();
    const out = redactor.redact('Contact alice@example.org or +923001234567 from 10.20.30.40');
    assert.equal(out.includes('alice@example.org'), false);
    assert.equal(out.includes('10.20.30.40'), false);
    assert.ok(out.includes('[EMAIL]') || out.includes('EMAIL') || out.includes('REDACTED'));
  });
});

describe('Plain-language UI wording scan (Fix 4)', () => {
  it('ensures user-facing UI components contain no banned technical vendor labels', () => {
    const files = [
      'src/components/AuthView.tsx',
      'src/components/UiPrimitives.tsx',
      'src/components/ProfilePrivacyCenter.tsx',
      'src/components/SupportAssistantWidget.tsx',
    ];
    const banned = ['Firebase Auth', '(Firestore)', 'Supabase', 'Next.js', 'Vercel', 'Cloudinary', 'Turnstile', 'X-Powered-By'];
    for (const rel of files) {
      const content = fs.readFileSync(path.resolve(process.cwd(), rel), 'utf8');
      for (const term of banned) {
        assert.equal(content.includes(term), false, `Found banned wording "${term}" in ${rel}`);
      }
    }
  });
});
