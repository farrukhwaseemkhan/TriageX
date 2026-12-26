import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type Request, type Response, type Router } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import {
  DATA_DIR,
  EVIDENCE_DIR as SHARED_EVIDENCE_DIR,
  defaultTotpAuthenticator,
  type TotpAuthenticator,
} from './security.ts';

export const SECURITY_HARDENING_MIGRATION = '20261219_003_security_hardening';
export const REMOVE_PHONE_MIGRATION = '20261224_004_remove_phone_options';

export const AVATAR_DIR = path.join(DATA_DIR, 'avatars');
export const EVIDENCE_DIR = SHARED_EVIDENCE_DIR;

export interface AllowedFileTypeRow {
  extension: string;
  mime_type: string;
  magic_hex: string;
  max_bytes: number;
  category: 'image' | 'document' | 'archive' | 'log';
  allowed_for_avatars: number;
  enabled: number;
}

/**
 * Forward-only schema migration for Fix 1 (TOTP replay prevention), Fix 6
 * (single-source-of-truth allowed_file_types lookup), and Fix 7
 * (duplicate-prevention indexes and triggers on users).
 */
export class SecurityHardeningMigration {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  public apply(): void {
    // 1. Add last_totp_step column to users for single-use TOTP anti-replay (Fix 1)
    const userCols = this.db.prepare('PRAGMA table_info(users)').all() as Array<{ name: string }>;
    if (!userCols.some((c) => c.name === 'last_totp_step')) {
      this.db.exec('ALTER TABLE users ADD COLUMN last_totp_step INTEGER;');
    }

    // 2. Single source of truth for allowed file types (Fix 6 — NO videos, SVG, HTML, or executables)
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS allowed_file_types (
        extension TEXT PRIMARY KEY,
        mime_type TEXT NOT NULL,
        magic_hex TEXT NOT NULL,
        max_bytes INTEGER NOT NULL CHECK (max_bytes > 0),
        category TEXT NOT NULL CHECK (category IN ('image','document','archive','log')),
        allowed_for_avatars INTEGER NOT NULL DEFAULT 0 CHECK (allowed_for_avatars IN (0,1)),
        enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1))
      );
    `);

    const defaults: Array<[string, string, string, number, 'image' | 'document' | 'archive' | 'log', number]> = [
      ['png', 'image/png', '89504e470d0a1a0a', 2 * 1024 * 1024, 'image', 1],
      ['jpg', 'image/jpeg', 'ffd8ff', 2 * 1024 * 1024, 'image', 1],
      ['jpeg', 'image/jpeg', 'ffd8ff', 2 * 1024 * 1024, 'image', 1],
      ['webp', 'image/webp', '52494646', 2 * 1024 * 1024, 'image', 1],
      ['pdf', 'application/pdf', '25504446', 10 * 1024 * 1024, 'document', 0],
      ['txt', 'text/plain', '', 5 * 1024 * 1024, 'log', 0],
      ['log', 'text/plain', '', 5 * 1024 * 1024, 'log', 0],
      ['csv', 'text/csv', '', 5 * 1024 * 1024, 'log', 0],
      ['eml', 'message/rfc822', '', 5 * 1024 * 1024, 'log', 0],
    ];
    const insType = this.db.prepare(`
      INSERT OR IGNORE INTO allowed_file_types (extension, mime_type, magic_hex, max_bytes, category, allowed_for_avatars, enabled)
      VALUES (?, ?, ?, ?, ?, ?, 1)
    `);
    for (const [ext, mime, hex, maxBytes, cat, forAvatars] of defaults) {
      insType.run(ext, mime, hex, maxBytes, cat, forAvatars);
    }

    // 3. Enforce unique normalized lowercase email (Fix 7)
    const dupEmails = this.db
      .prepare('SELECT lower(trim(email)) as norm, COUNT(*) as c FROM users GROUP BY norm HAVING c > 1')
      .all() as Array<{ norm: string; c: number }>;
    if (dupEmails.length === 0) {
      this.db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_norm_unique ON users (lower(trim(email)));');
    }

    // Triggers block inserting/updating an email differing only by case or whitespace
    this.db.exec(`
      CREATE TRIGGER IF NOT EXISTS trg_users_email_norm_insert
      BEFORE INSERT ON users
      WHEN EXISTS (SELECT 1 FROM users WHERE lower(trim(email)) = lower(trim(NEW.email)))
      BEGIN
        SELECT RAISE(ABORT, 'DUPLICATE_NORMALIZED_EMAIL');
      END;

      CREATE TRIGGER IF NOT EXISTS trg_users_email_norm_update
      BEFORE UPDATE OF email ON users
      WHEN lower(trim(NEW.email)) != lower(trim(OLD.email))
       AND EXISTS (SELECT 1 FROM users WHERE id != NEW.id AND lower(trim(email)) = lower(trim(NEW.email)))
      BEGIN
        SELECT RAISE(ABORT, 'DUPLICATE_NORMALIZED_EMAIL');
      END;
    `);

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        name TEXT PRIMARY KEY,
        applied_at TEXT NOT NULL
      );
    `);
    this.db.prepare('INSERT OR IGNORE INTO schema_migrations (name, applied_at) VALUES (?, ?)').run(
      SECURITY_HARDENING_MIGRATION,
      new Date().toISOString()
    );

    // 4. Remove phone number options across users and notifications (idempotent forward migration)
    this.db.exec('DROP INDEX IF EXISTS idx_users_phone_unique;');
    const updatedUserCols = this.db.prepare('PRAGMA table_info(users)').all() as Array<{ name: string }>;
    if (updatedUserCols.some((c) => c.name === 'phone')) {
      this.db.exec('ALTER TABLE users DROP COLUMN phone;');
    }

    if (
      updatedUserCols.some((c) => c.name === 'notification_pref') &&
      updatedUserCols.some((c) => c.name === 'privacy_prefs')
    ) {
      const prefRows = this.db
        .prepare('SELECT id, notification_pref, privacy_prefs FROM users')
        .all() as Array<{ id: string; notification_pref: string; privacy_prefs: string }>;
      const updPrefs = this.db.prepare('UPDATE users SET notification_pref = ?, privacy_prefs = ? WHERE id = ?');
      for (const row of prefRows) {
        let changed = false;
        let nextNotif = row.notification_pref;
        let nextPrivacy = row.privacy_prefs;
        try {
          const parsedNotif = JSON.parse(row.notification_pref) as Record<string, unknown>;
          if ('sms' in parsedNotif) {
            delete parsedNotif.sms;
            nextNotif = JSON.stringify(parsedNotif);
            changed = true;
          }
        } catch {
          // leave malformed legacy JSON untouched
        }
        try {
          const parsedPrivacy = JSON.parse(row.privacy_prefs) as Record<string, unknown>;
          if ('hidePhoneFromDirectory' in parsedPrivacy) {
            delete parsedPrivacy.hidePhoneFromDirectory;
            nextPrivacy = JSON.stringify(parsedPrivacy);
            changed = true;
          }
        } catch {
          // leave malformed legacy JSON untouched
        }
        if (changed) {
          updPrefs.run(nextNotif, nextPrivacy, row.id);
        }
      }
    }

    const notifTable = this.db
      .prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='notifications'")
      .get() as { sql?: string } | undefined;
    if (notifTable?.sql && notifTable.sql.includes("'sms'")) {
      this.db.exec('PRAGMA foreign_keys = OFF;');
      try {
        this.db.exec('BEGIN;');
        this.db.exec(`
          CREATE TABLE notifications_new (
            id TEXT PRIMARY KEY,
            incident_id TEXT REFERENCES incidents(id) ON DELETE RESTRICT,
            recipient_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            event TEXT NOT NULL,
            message TEXT NOT NULL,
            channel TEXT NOT NULL CHECK (channel IN ('in_app','email')),
            status TEXT NOT NULL CHECK (status IN ('queued','sent','delivered','failed','retried')),
            attempts INTEGER NOT NULL DEFAULT 1,
            last_error_safe TEXT,
            read_at TEXT,
            created_at TEXT NOT NULL
          );
          INSERT INTO notifications_new (
            id, incident_id, recipient_id, event, message, channel, status, attempts, last_error_safe, read_at, created_at
          )
          SELECT
            id, incident_id, recipient_id, event, message,
            CASE WHEN channel = 'sms' THEN 'in_app' ELSE channel END,
            status, attempts, last_error_safe, read_at, created_at
          FROM notifications;
          DROP TABLE notifications;
          ALTER TABLE notifications_new RENAME TO notifications;
          COMMIT;
        `);
      } catch (err) {
        try {
          this.db.exec('ROLLBACK;');
        } catch {
          // ignore
        }
        throw err;
      } finally {
        this.db.exec('PRAGMA foreign_keys = ON;');
      }
    }

    this.db.prepare('INSERT OR IGNORE INTO schema_migrations (name, applied_at) VALUES (?, ?)').run(
      REMOVE_PHONE_MIGRATION,
      new Date().toISOString()
    );
  }
}

/**
 * Verifies a 6-digit TOTP code against the account's secret and atomically
 * consumes the current 30-second step to prevent code replay (Fix 1).
 */
export class TotpReplayGuard {
  private readonly db: DatabaseSync;
  private readonly totp: TotpAuthenticator;

  constructor(db: DatabaseSync, totp: TotpAuthenticator = defaultTotpAuthenticator) {
    this.db = db;
    this.totp = totp;
  }

  public verifyAndConsume(userId: string, secret: string, code: string, nowMs = Date.now()): boolean {
    if (!/^\d{6}$/.test(code) || !secret) return false;
    if (!this.totp.verify(secret, code, nowMs)) return false;

    const currentStep = Math.floor(nowMs / 30_000);
    const row = this.db.prepare('SELECT last_totp_step FROM users WHERE id = ?').get(userId) as
      | { last_totp_step: number | null }
      | undefined;
    const prevStep = row?.last_totp_step ?? -1;
    if (prevStep >= currentStep) return false;

    const res = this.db
      .prepare('UPDATE users SET last_totp_step = ? WHERE id = ? AND (last_totp_step IS NULL OR last_totp_step < ?)')
      .run(currentStep, userId, currentStep);
    return Number(res.changes) === 1;
  }
}

/**
 * Manages profile photo uploads in a dedicated directory separate from
 * incident evidence, enforcing allowed_file_types, magic-byte validation,
 * random filenames, and orphan cleanup (Fix 6).
 */
export class AvatarStorageService {
  private readonly db: DatabaseSync;
  private readonly baseDir: string;

  constructor(db: DatabaseSync, avatarDir = AVATAR_DIR) {
    this.db = db;
    this.baseDir = path.resolve(avatarDir);
    fs.mkdirSync(this.baseDir, { recursive: true });
  }

  public validateBuffer(
    originalName: string,
    declaredMime: string,
    buffer: Buffer
  ): { ok: true; ext: string; mimeType: string } | { ok: false; error: string } {
    if (!originalName || originalName.includes('\0') || originalName.includes('..') || /[/\\]/.test(originalName)) {
      return { ok: false, error: 'Invalid image file name.' };
    }
    const baseName = originalName.trim().toLowerCase();
    const parts = baseName.split('.');
    if (parts.length < 2) {
      return { ok: false, error: 'File must have a valid image extension (.png, .jpg, or .webp).' };
    }
    if (parts.length > 2) {
      const middleParts = parts.slice(1, -1);
      const dangerous = new Set(['svg', 'html', 'htm', 'js', 'php', 'exe', 'sh', 'ps1', 'bat', 'py', 'zip', 'mp4', 'mov']);
      if (middleParts.some((p) => dangerous.has(p))) {
        return { ok: false, error: 'Unsupported or unsafe file extension.' };
      }
    }
    const ext = parts[parts.length - 1] ?? '';

    const row = this.db
      .prepare('SELECT extension, mime_type, magic_hex, max_bytes, category, allowed_for_avatars, enabled FROM allowed_file_types WHERE extension = ?')
      .get(ext) as AllowedFileTypeRow | undefined;

    if (!row || row.enabled !== 1 || row.allowed_for_avatars !== 1) {
      return { ok: false, error: 'Only PNG, JPG, and WebP profile photos are allowed.' };
    }
    if (buffer.length === 0) {
      return { ok: false, error: 'The selected image file is empty.' };
    }
    if (buffer.length > row.max_bytes) {
      const mb = (row.max_bytes / (1024 * 1024)).toFixed(0);
      return { ok: false, error: `Profile photo must be smaller than ${mb} MB.` };
    }
    const cleanMime = declaredMime.trim().toLowerCase();
    if (cleanMime && cleanMime !== row.mime_type && !(ext === 'jpg' && cleanMime === 'image/jpg')) {
      return { ok: false, error: 'Declared file type does not match the image format.' };
    }

    if (ext === 'png') {
      if (buffer.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a') {
        return { ok: false, error: 'File contents do not match a valid PNG image.' };
      }
    } else if (ext === 'jpg' || ext === 'jpeg') {
      if (buffer.subarray(0, 3).toString('hex') !== 'ffd8ff') {
        return { ok: false, error: 'File contents do not match a valid JPEG image.' };
      }
    } else if (ext === 'webp') {
      const riff = buffer.subarray(0, 4).toString('ascii');
      const webp = buffer.subarray(8, 12).toString('ascii');
      if (riff !== 'RIFF' || webp !== 'WEBP') {
        return { ok: false, error: 'File contents do not match a valid WebP image.' };
      }
    }

    const headAscii = buffer.subarray(0, 256).toString('latin1').toLowerCase();
    if (headAscii.includes('<svg') || headAscii.includes('<script') || headAscii.includes('<?php') || headAscii.includes('<html')) {
      return { ok: false, error: 'File contents failed safety verification.' };
    }

    return { ok: true, ext: ext === 'jpeg' ? 'jpg' : ext, mimeType: row.mime_type };
  }

  public safeResolve(fileName: string): string | null {
    if (!/^[0-9a-f-]{36}\.(png|jpg|webp)$/i.test(fileName)) return null;
    const resolved = path.resolve(this.baseDir, fileName);
    if (!resolved.startsWith(this.baseDir + path.sep)) return null;
    return resolved;
  }

  public replaceUserAvatar(userId: string, originalName: string, mimeType: string, buffer: Buffer): { ok: true; avatarUrl: string } | { ok: false; error: string } {
    const check = this.validateBuffer(originalName, mimeType, buffer);
    if (!check.ok) return check;

    const newFileName = `${crypto.randomUUID()}.${check.ext}`;
    const destPath = this.safeResolve(newFileName);
    if (!destPath) return { ok: false, error: 'Unable to save profile photo.' };

    const prevRow = this.db.prepare('SELECT avatar_url FROM users WHERE id = ?').get(userId) as
      | { avatar_url: string | null }
      | undefined;

    fs.writeFileSync(destPath, buffer);
    const newAvatarUrl = `/api/avatars/${newFileName}`;
    this.db.prepare('UPDATE users SET avatar_url = ? WHERE id = ?').run(newAvatarUrl, userId);

    this.deleteOwnedFile(prevRow?.avatar_url ?? null, destPath);
    return { ok: true, avatarUrl: newAvatarUrl };
  }

  public removeUserAvatar(userId: string): void {
    const prevRow = this.db.prepare('SELECT avatar_url FROM users WHERE id = ?').get(userId) as
      | { avatar_url: string | null }
      | undefined;
    this.db.prepare('UPDATE users SET avatar_url = NULL WHERE id = ?').run(userId);
    this.deleteOwnedFile(prevRow?.avatar_url ?? null, null);
  }

  private deleteOwnedFile(avatarUrl: string | null, exceptPath: string | null): void {
    if (!avatarUrl || !avatarUrl.startsWith('/api/avatars/')) return;
    const oldName = avatarUrl.replace('/api/avatars/', '');
    const oldPath = this.safeResolve(oldName);
    if (oldPath && oldPath !== exceptPath && fs.existsSync(oldPath)) {
      try {
        fs.unlinkSync(oldPath);
      } catch {
        // ignore cleanup failure
      }
    }
  }

  public createRouter(deps: {
    requireAuth: (req: Request, res: Response) => { userId: string } | null;
    appendAuditLog: (params: {
      actorId: string | null;
      actorType: 'user' | 'system' | 'external';
      action: string;
      targetType: string;
      targetId: string;
      outcome: 'success' | 'denied' | 'failed';
      reason?: string;
      ipHash?: string;
    }) => void;
    getClientIpHash: (req: Request) => string;
    checkRateLimit: (key: string, max: number, windowMs: number) => { allowed: boolean };
  }): Router {
    const router = express.Router();

    router.post('/auth/profile/avatar', express.json({ limit: '4mb' }), (req, res) => {
      const ctx = deps.requireAuth(req, res);
      if (!ctx) return;

      const rl = deps.checkRateLimit(`avatar:${ctx.userId}`, 10, 60 * 60_000);
      if (!rl.allowed) {
        return res.status(429).json({ error: 'Too many photo uploads. Please try again later.' });
      }

      const originalName = String(req.body?.fileName ?? '');
      const declaredMime = String(req.body?.mimeType ?? '');
      const contentBase64 = String(req.body?.contentBase64 ?? '');
      if (!originalName || !contentBase64) {
        return res.status(400).json({ error: 'Please select an image file to upload.' });
      }

      const rawBase64 = contentBase64.includes(',') ? contentBase64.split(',')[1] ?? '' : contentBase64;
      let buffer: Buffer;
      try {
        buffer = Buffer.from(rawBase64, 'base64');
      } catch {
        return res.status(400).json({ error: 'Image upload could not be read.' });
      }

      const result = this.replaceUserAvatar(ctx.userId, originalName, declaredMime, buffer);
      if (!result.ok) {
        return res.status(400).json({ error: result.error });
      }

      deps.appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'profile_avatar_updated',
        targetType: 'user',
        targetId: ctx.userId,
        outcome: 'success',
        reason: 'Updated profile photo in separate image storage.',
        ipHash: deps.getClientIpHash(req),
      });

      return res.status(201).json({ avatarUrl: result.avatarUrl });
    });

    router.delete('/auth/profile/avatar', (req, res) => {
      const ctx = deps.requireAuth(req, res);
      if (!ctx) return;

      this.removeUserAvatar(ctx.userId);
      deps.appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'profile_avatar_removed',
        targetType: 'user',
        targetId: ctx.userId,
        outcome: 'success',
        reason: 'Removed profile photo.',
        ipHash: deps.getClientIpHash(req),
      });

      return res.json({ avatarUrl: null });
    });

    router.get('/avatars/:filename', (req, res) => {
      const ctx = deps.requireAuth(req, res);
      if (!ctx) return;
      const fileName = String(req.params.filename ?? '');
      const filePath = this.safeResolve(fileName);
      if (!filePath || !fs.existsSync(filePath)) {
        return res.status(404).json({ error: 'Not found.' });
      }
      const ext = fileName.split('.').pop()?.toLowerCase() ?? '';
      const mime = ext === 'png' ? 'image/png' : ext === 'webp' ? 'image/webp' : 'image/jpeg';
      res.setHeader('Content-Type', mime);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cache-Control', 'private, max-age=300');
      return res.sendFile(filePath);
    });

    return router;
  }
}

// Thin backward-compatible exports
export const initSecurityHardeningSchema = (db: DatabaseSync) => new SecurityHardeningMigration(db).apply();
export const verifyAndConsumeTotp = (db: DatabaseSync, userId: string, secret: string, code: string, nowMs?: number) =>
  new TotpReplayGuard(db).verifyAndConsume(userId, secret, code, nowMs);
export const validateAvatarBuffer = (db: DatabaseSync, originalName: string, declaredMime: string, buffer: Buffer) =>
  new AvatarStorageService(db).validateBuffer(originalName, declaredMime, buffer);
export const safeResolveInDir = (baseDir: string, fileName: string) => {
  if (!/^[0-9a-f-]{36}\.(png|jpg|webp)$/i.test(fileName)) return null;
  const resolved = path.resolve(baseDir, fileName);
  return resolved.startsWith(path.resolve(baseDir) + path.sep) ? resolved : null;
};
export const createAvatarRouter = (deps: {
  db: DatabaseSync;
  requireAuth: (req: Request, res: Response) => { userId: string } | null;
  appendAuditLog: Parameters<AvatarStorageService['createRouter']>[0]['appendAuditLog'];
  getClientIpHash: (req: Request) => string;
  checkRateLimit: (key: string, max: number, windowMs: number) => { allowed: boolean };
  avatarDir?: string;
}) => new AvatarStorageService(deps.db, deps.avatarDir).createRouter(deps);
