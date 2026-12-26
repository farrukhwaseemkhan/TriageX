import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { RX } from '../src/shared/validation.ts';

export const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const DATA_DIR = process.env.CIMS_DATA_DIR
  ? path.resolve(process.env.CIMS_DATA_DIR)
  : path.join(PROJECT_ROOT, 'data');
export const AVATAR_DIR = path.join(DATA_DIR, 'avatars');
export const BACKUP_DIR = path.join(DATA_DIR, 'backups');
export const EVIDENCE_DIR = process.env.CIMS_EVIDENCE_DIR
  ? path.resolve(process.env.CIMS_EVIDENCE_DIR)
  : path.join(PROJECT_ROOT, 'storage', 'evidence');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(AVATAR_DIR, { recursive: true });
fs.mkdirSync(BACKUP_DIR, { recursive: true });
fs.mkdirSync(EVIDENCE_DIR, { recursive: true });

function loadOrCreatePersistentSecret(): string {
  const fromEnv = process.env.CIMS_SESSION_SECRET?.trim() ?? '';
  if (fromEnv.length >= 16) return fromEnv;

  const secretFile = path.join(DATA_DIR, '.session_secret');
  try {
    if (fs.existsSync(secretFile)) {
      const existing = fs.readFileSync(secretFile, 'utf8').trim();
      if (existing.length >= 32) return existing;
    }
    const generated = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(secretFile, generated, { mode: 0o600, encoding: 'utf8' });
    return generated;
  } catch {
    return crypto.randomBytes(32).toString('hex');
  }
}

const SERVER_SECRET = loadOrCreatePersistentSecret();

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

const EXT_TO_MIMES: Record<string, string[]> = {
  pdf: ['application/pdf'],
  png: ['image/png'],
  jpg: ['image/jpeg'],
  jpeg: ['image/jpeg'],
  txt: ['text/plain'],
  log: ['text/plain', 'application/octet-stream'],
  csv: ['text/csv', 'text/plain', 'application/csv'],
  eml: ['message/rfc822', 'text/plain'],
  pcap: ['application/vnd.tcpdump.pcap', 'application/octet-stream'],
  zip: ['application/zip', 'application/x-zip-compressed'],
};

/**
 * Cryptographic primitives for password hashing (scrypt), HMAC signing,
 * SHA-256 digests, constant-time comparison, OTP codes, and recovery codes.
 */
export class CryptoService {
  private readonly secret: string;

  constructor(secret = SERVER_SECRET) {
    this.secret = secret;
  }

  public sha256Hex(input: string | Buffer): string {
    return crypto.createHash('sha256').update(input).digest('hex');
  }

  public hmacSha256Hex(payload: string | Buffer, secret = this.secret): string {
    return crypto.createHmac('sha256', secret).update(payload).digest('hex');
  }

  public constantTimeEqual(a: string, b: string): boolean {
    const bufA = Buffer.from(a);
    const bufB = Buffer.from(b);
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
  }

  public hashPassword(password: string): string {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
    return `${salt}:${derived}`;
  }

  public verifyPassword(password: string, stored: string | null): boolean {
    if (!stored || !stored.includes(':')) return false;
    const [salt, hexHash] = stored.split(':');
    if (!salt || !hexHash) return false;
    const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
    return this.constantTimeEqual(derived, hexHash);
  }

  public generateSessionToken(): string {
    return crypto.randomBytes(32).toString('base64url');
  }

  public generateOtpCode(): string {
    return String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
  }

  public hashOtpCode(code: string, salt: string): string {
    return this.sha256Hex(`${salt}:${code}`);
  }

  public generateRecoveryCodes(count = 10): string[] {
    const codes: string[] = [];
    for (let i = 0; i < count; i++) {
      const part1 = crypto.randomBytes(2).toString('hex').toUpperCase();
      const part2 = crypto.randomBytes(2).toString('hex').toUpperCase();
      codes.push(`${part1}-${part2}`);
    }
    return codes;
  }
}

/**
 * Time-based One-Time Password (TOTP) generator and verifier (RFC 6238).
 */
export class TotpAuthenticator {
  private readonly cryptoService: CryptoService;
  private readonly issuer: string;

  constructor(cryptoService: CryptoService, issuer = 'TriageX') {
    this.cryptoService = cryptoService;
    this.issuer = issuer;
  }

  public generateSecret(): string {
    const bytes = crypto.randomBytes(20);
    let bits = 0;
    let value = 0;
    let output = '';
    for (const byte of bytes) {
      value = (value << 8) | byte;
      bits += 8;
      while (bits >= 5) {
        output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
        bits -= 5;
      }
    }
    if (bits > 0) {
      output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
    }
    return output;
  }

  private decodeBase32(base32: string): Buffer {
    const cleaned = base32.toUpperCase().replace(/[^A-Z2-7]/g, '');
    let bits = 0;
    let value = 0;
    const bytes: number[] = [];
    for (const ch of cleaned) {
      const idx = BASE32_ALPHABET.indexOf(ch);
      if (idx === -1) continue;
      value = (value << 5) | idx;
      bits += 5;
      if (bits >= 8) {
        bytes.push((value >>> (bits - 8)) & 0xff);
        bits -= 8;
      }
    }
    return Buffer.from(bytes);
  }

  public computeAt(secretBase32: string, counter: number): string {
    const key = this.decodeBase32(secretBase32);
    const msg = Buffer.alloc(8);
    msg.writeBigUInt64BE(BigInt(counter), 0);
    const hmac = crypto.createHmac('sha1', key).update(msg).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const code =
      ((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff);
    return String(code % 1_000_000).padStart(6, '0');
  }

  public verify(secretBase32: string, candidate: string, nowMs = Date.now()): boolean {
    if (!/^\d{6}$/.test(candidate)) return false;
    const step = Math.floor(nowMs / 1000 / 30);
    for (let delta = -1; delta <= 1; delta++) {
      if (this.cryptoService.constantTimeEqual(this.computeAt(secretBase32, step + delta), candidate)) {
        return true;
      }
    }
    return false;
  }

  public buildOtpAuthUri(email: string, secret: string): string {
    const encodedIssuer = encodeURIComponent(this.issuer);
    const label = encodeURIComponent(`${this.issuer}:${email}`);
    return `otpauth://totp/${label}?secret=${secret}&issuer=${encodedIssuer}&algorithm=SHA1&digits=6&period=30`;
  }
}

/**
 * Strips direct personal identifiers and internal network addresses before
 * text leaves the server for an external AI call.
 */
export class PiiRedactor {
  public redact(input: string): string {
    return input
      .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[REDACTED_EMAIL]')
      .replace(/(?:\+92|0)3\d{9}\b/g, '[REDACTED_PHONE]')
      .replace(/\b\d{5}-\d{7}-\d\b/g, '[REDACTED_ID]')
      .replace(/\b(?:\d[ -]?){13,19}\b/g, '[REDACTED_NUMBER]')
      .replace(/\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b/g, '[INTERNAL_IP]');
  }
}

interface RateBucket {
  count: number;
  resetAt: number;
}

/**
 * Fixed-window per-key rate limiter with periodic stale-bucket pruning.
 */
export class RateLimiter {
  private readonly buckets = new Map<string, RateBucket>();

  public check(key: string, maxRequests: number, windowMs: number): { allowed: boolean; retryAfterSec: number } {
    const now = Date.now();
    if (this.buckets.size > 5000) {
      for (const [k, v] of this.buckets) {
        if (v.resetAt <= now) this.buckets.delete(k);
      }
    }
    const current = this.buckets.get(key);
    if (!current || current.resetAt <= now) {
      this.buckets.set(key, { count: 1, resetAt: now + windowMs });
      return { allowed: true, retryAfterSec: 0 };
    }
    if (current.count >= maxRequests) {
      return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((current.resetAt - now) / 1000)) };
    }
    current.count += 1;
    return { allowed: true, retryAfterSec: 0 };
  }

  public reset(key: string): void {
    this.buckets.delete(key);
  }
}

/**
 * Validates evidence uploads (extension, MIME, double-extension, magic bytes)
 * and enforces strict directory confinement inside the evidence vault.
 */
export class FileGuard {
  private readonly evidenceDir: string;
  private readonly cryptoService: CryptoService;

  constructor(evidenceDir: string, cryptoService: CryptoService) {
    this.evidenceDir = path.resolve(evidenceDir);
    this.cryptoService = cryptoService;
  }

  public matchesMagicBytes(ext: string, buffer: Buffer): boolean {
    if (buffer.length === 0) return false;
    switch (ext) {
      case 'pdf':
        return buffer.subarray(0, 5).toString('ascii') === '%PDF-';
      case 'png':
        return (
          buffer.length >= 8 &&
          buffer[0] === 0x89 &&
          buffer[1] === 0x50 &&
          buffer[2] === 0x4e &&
          buffer[3] === 0x47 &&
          buffer[4] === 0x0d &&
          buffer[5] === 0x0a &&
          buffer[6] === 0x1a &&
          buffer[7] === 0x0a
        );
      case 'jpg':
      case 'jpeg':
        return buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
      case 'zip':
        return buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b && (buffer[2] === 0x03 || buffer[2] === 0x05);
      case 'pcap':
        return (
          buffer.length >= 4 &&
          ((buffer[0] === 0xd4 && buffer[1] === 0xc3 && buffer[2] === 0xb2 && buffer[3] === 0xa1) ||
            (buffer[0] === 0xa1 && buffer[1] === 0xb2 && buffer[2] === 0xc3 && buffer[3] === 0xd4) ||
            (buffer[0] === 0x0a && buffer[1] === 0x0d && buffer[2] === 0x0d && buffer[3] === 0x0a))
        );
      case 'txt':
      case 'log':
      case 'csv':
      case 'eml': {
        if (buffer.includes(0x00)) return false;
        const sample = buffer.subarray(0, 512).toString('utf8').toLowerCase();
        if (sample.includes('<script') || sample.includes('<!doctype html') || sample.includes('<svg')) {
          return false;
        }
        return true;
      }
      default:
        return false;
    }
  }

  public validateEvidenceUpload(params: {
    originalName: string;
    mimeType: string;
    buffer: Buffer;
    allowedExtensions: string[];
    maxBytes: number;
  }): { ok: true; safeOriginalName: string; ext: string; sha256: string } | { ok: false; message: string } {
    const rawName = path.basename(params.originalName).replace(/[\u0000-\u001F\u007F]/g, '');
    if (!rawName || rawName.includes('/') || rawName.includes('\\') || rawName.includes('..')) {
      return { ok: false, message: 'Filename contains disallowed path characters.' };
    }
    const parts = rawName.split('.');
    if (parts.length < 2) {
      return { ok: false, message: 'Evidence file must have a valid extension.' };
    }
    if (parts.length > 2) {
      const innerExt = parts[parts.length - 2].toLowerCase();
      if (['php', 'js', 'ts', 'exe', 'sh', 'bat', 'html', 'htm', 'svg', 'jsp', 'asp'].includes(innerExt)) {
        return { ok: false, message: 'Double extensions with executable or script types are rejected.' };
      }
    }
    const ext = parts[parts.length - 1].toLowerCase();
    if (!params.allowedExtensions.includes(ext)) {
      return { ok: false, message: `File type .${ext} is not permitted by policy.` };
    }
    if (params.buffer.length === 0) {
      return { ok: false, message: 'Zero-byte evidence files are not permitted.' };
    }
    if (params.buffer.length > params.maxBytes) {
      return { ok: false, message: `Evidence file exceeds the ${Math.round(params.maxBytes / (1024 * 1024))} MB policy limit.` };
    }
    const allowedMimes = EXT_TO_MIMES[ext] ?? [];
    const cleanMime = params.mimeType.split(';')[0].trim().toLowerCase();
    if (cleanMime && allowedMimes.length > 0 && !allowedMimes.includes(cleanMime)) {
      return { ok: false, message: `Reported MIME type (${cleanMime}) does not match .${ext}.` };
    }
    if (!this.matchesMagicBytes(ext, params.buffer)) {
      return { ok: false, message: `File signature does not match the .${ext} format.` };
    }
    const safeOriginalName = RX.safeFilename.test(rawName) ? rawName : `evidence_${Date.now()}.${ext}`;
    return {
      ok: true,
      safeOriginalName,
      ext,
      sha256: this.cryptoService.sha256Hex(params.buffer),
    };
  }

  public resolveEvidencePath(storageName: string): string {
    const safeBase = path.basename(storageName);
    if (safeBase !== storageName || !/^[a-f0-9-]+\.[a-z0-9]+$/i.test(safeBase)) {
      throw new Error('Invalid storage filename.');
    }
    const resolved = path.resolve(this.evidenceDir, safeBase);
    if (!resolved.startsWith(this.evidenceDir + path.sep)) {
      throw new Error('Evidence path outside storage vault.');
    }
    return resolved;
  }
}

// Default shared instances (used by thin backward-compatible exports below)
export const defaultCryptoService = new CryptoService();
export const defaultTotpAuthenticator = new TotpAuthenticator(defaultCryptoService);
export const defaultPiiRedactor = new PiiRedactor();
export const defaultRateLimiter = new RateLimiter();
export const defaultFileGuard = new FileGuard(EVIDENCE_DIR, defaultCryptoService);

export const sha256Hex = (input: string | Buffer) => defaultCryptoService.sha256Hex(input);
export const hmacSha256Hex = (payload: string | Buffer, secret?: string) => defaultCryptoService.hmacSha256Hex(payload, secret);
export const constantTimeEqual = (a: string, b: string) => defaultCryptoService.constantTimeEqual(a, b);
export const hashPassword = (password: string) => defaultCryptoService.hashPassword(password);
export const verifyPassword = (password: string, stored: string | null) => defaultCryptoService.verifyPassword(password, stored);
export const generateSessionToken = () => defaultCryptoService.generateSessionToken();
export const generateOtpCode = () => defaultCryptoService.generateOtpCode();
export const hashOtpCode = (code: string, salt: string) => defaultCryptoService.hashOtpCode(code, salt);
export const generateRecoveryCodes = (count = 10) => defaultCryptoService.generateRecoveryCodes(count);
export const generateTotpSecret = () => defaultTotpAuthenticator.generateSecret();
export const verifyTotpCode = (secretBase32: string, candidate: string, nowMs?: number) =>
  defaultTotpAuthenticator.verify(secretBase32, candidate, nowMs);
export const buildOtpAuthUri = (email: string, secret: string) => defaultTotpAuthenticator.buildOtpAuthUri(email, secret);
export const redactTextForAi = (input: string) => defaultPiiRedactor.redact(input);
export const checkRateLimit = (key: string, maxRequests: number, windowMs: number) =>
  defaultRateLimiter.check(key, maxRequests, windowMs);
export const validateEvidenceUpload = (params: Parameters<FileGuard['validateEvidenceUpload']>[0]) =>
  defaultFileGuard.validateEvidenceUpload(params);
export const resolveEvidencePath = (storageName: string) => defaultFileGuard.resolveEvidencePath(storageName);
