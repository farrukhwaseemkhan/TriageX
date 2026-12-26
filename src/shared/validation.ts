import { z } from 'zod';
import {
  ACTION_TYPES,
  INCIDENT_CATEGORIES,
  INCIDENT_STATUSES,
  ROLE_NAMES,
  SEVERITY_LEVELS,
} from './types.ts';

export const RX = {
  email: /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$/,
  password: /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9\s]).{12,128}$/,
  personName: /^\p{L}[\p{L}\p{M} .'’-]{1,79}$/u,
  incidentId: /^INC-\d{4}-\d{6}$/,
  uuid: /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
  title: /^[^<>\u0000-\u001F\u007F]{5,120}$/,
  ipv4: /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/,
  domain: /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i,
  sha256: /^[a-f0-9]{64}$/i,
  sha512: /^[a-f0-9]{128}$/i,
  cveId: /^CVE-\d{4}-\d{4,7}$/,
  cweId: /^CWE-\d{1,5}$/,
  usernameOrStaffId: /^[A-Za-z0-9][A-Za-z0-9._-]{2,49}$/,
  safeFilename: /^[A-Za-z0-9][A-Za-z0-9._ -]{0,99}$/,
  assetName: /^[A-Za-z0-9][A-Za-z0-9._:/ -]{1,99}$/,
  cnic: /\b\d{5}-\d{7}-\d\b/,
};

/**
 * Rejects control characters, null bytes, and Unicode bidirectional override
 * characters used in homograph / spoofing attacks (Fix 5 §3).
 */
export function hasUnsafeChars(input: string): boolean {
  return /[\u0000\u202A-\u202E\u2066-\u2069]/.test(input);
}

/**
 * Allows only relative in-app paths starting with "/" (blocks open redirects).
 */
export function isSafeReturnPath(raw: string): boolean {
  return /^\/(?!\/)[A-Za-z0-9/_?=&.%-]*$/.test(raw);
}

const DISPOSABLE_DOMAINS = new Set([
  'mailinator.com',
  'tempmail.com',
  '10minutemail.com',
  'guerrillamail.com',
  'yopmail.com',
  'trashmail.com',
]);

const COMMON_PASSWORDS = new Set([
  'password123!',
  'password1234567',
  'password12345678',
  'admin123456!',
  'admin1234567890',
  'welcome12345!',
  'welcome12345678',
  'qwerty123456!',
  'qwerty123456789',
  'cybersecurity1!',
  'cybersecurity123',
  'changeme1234!',
  'changeme1234567',
  'p@ssword1234',
  '123456789012345',
  '1234567890123456',
  'letmein12345678',
  'indusgrid123456',
  'aegisdesk123456',
  'triagex123456',
  'correcthorsebatterystaple',
  'iloveyou1234567',
]);

export function isPlaceholderEmail(email: string): boolean {
  return email.trim().toLowerCase().endsWith('@no-email.invalid');
}

export function stripUnsafeChars(input: string, allowNewlines = false): string {
  const withoutNullOrZeroWidth = input.replace(/[\u0000\u200B-\u200D\uFEFF]/g, '');
  if (allowNewlines) {
    return withoutNullOrZeroWidth.replace(/[\u0001-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();
  }
  return withoutNullOrZeroWidth
    .replace(/[\u0001-\u001F\u007F]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function normalizeEmail(raw: string): string {
  return stripUnsafeChars(raw).normalize('NFKC').toLowerCase();
}

export function isDisposableEmail(email: string): boolean {
  const domain = email.split('@')[1]?.toLowerCase() ?? '';
  return DISPOSABLE_DOMAINS.has(domain);
}

export function passesLuhnCheck(digits: string): boolean {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

export function containsSensitiveIdentifier(text: string): string | null {
  if (RX.cnic.test(text)) {
    return 'Please do not enter national ID numbers (CNIC) in incident text (data minimization policy).';
  }
  const digitRuns = text.match(/\b(?:\d[ -]?){13,19}\b/g) ?? [];
  for (const run of digitRuns) {
    const digits = run.replace(/\D/g, '');
    if (digits.length >= 13 && digits.length <= 19 && passesLuhnCheck(digits)) {
      return 'Please do not enter payment card or bank card numbers in incident fields (data minimization policy).';
    }
  }
  return null;
}

function isBlockedIpv4Tuple(a: number, b: number): boolean {
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // Carrier-grade NAT 100.64.0.0/10
  if (a === 169 && b === 254) return true; // Link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function expandIpv6(rawHost: string): number[] | null {
  const addr = rawHost.replace(/^\[|\]$/g, '').split('%')[0] ?? '';
  if (!addr.includes(':')) return null;

  // Handle dotted-quad tail (e.g. ::ffff:127.0.0.1)
  let work = addr;
  const lastColon = work.lastIndexOf(':');
  const tail = work.slice(lastColon + 1);
  if (tail.includes('.')) {
    const octets = tail.split('.').map(Number);
    if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return null;
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    work = `${work.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const parts = work.split('::');
  if (parts.length > 2) return null;
  const left = parts[0] ? parts[0].split(':') : [];
  const right = parts[1] ? parts[1].split(':') : [];
  const missing = parts.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0) return null;
  const groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;
  const nums = groups.map((g) => (/^[0-9a-f]{1,4}$/i.test(g) ? parseInt(g, 16) : NaN));
  if (nums.some((n) => Number.isNaN(n))) return null;
  return nums;
}

function isBlockedIpv6(rawHost: string): boolean {
  const groups = expandIpv6(rawHost);
  if (!groups) return false;
  // Unspecified :: or Loopback ::1
  const first7Zero = groups.slice(0, 7).every((g) => g === 0);
  if (first7Zero && (groups[7] === 0 || groups[7] === 1)) return true;
  // IPv4-mapped ::ffff:0:0/96 or IPv4-compatible ::/96
  const isV4Mapped = groups.slice(0, 5).every((g) => g === 0) && (groups[5] === 0xffff || groups[5] === 0);
  if (isV4Mapped) {
    const a = (groups[6]! >> 8) & 0xff;
    const b = groups[6]! & 0xff;
    return isBlockedIpv4Tuple(a, b);
  }
  const g0 = groups[0]!;
  if ((g0 & 0xfe00) === 0xfc00) return true; // ULA fc00::/7
  if ((g0 & 0xffc0) === 0xfe80) return true; // Link-local fe80::/10
  if ((g0 & 0xffc0) === 0xfec0) return true; // Deprecated site-local fec0::/10
  if ((g0 & 0xff00) === 0xff00) return true; // Multicast ff00::/8
  return false;
}

export function validateSafeHttpUrl(raw: string): boolean {
  if (!raw || raw.length > 2048 || hasUnsafeChars(raw)) return false;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    // Block embedded credentials (user:pass@host)
    if (parsed.username || parsed.password) return false;
    // Strip trailing DNS root dot(s) so "localhost." cannot bypass checks
    const host = parsed.hostname.toLowerCase().replace(/\.+$/, '');
    if (!host) return false;
    // Block loopback, local, and internal hostnames
    if (
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal')
    ) {
      return false;
    }
    const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ipv4Match) {
      const a = Number(ipv4Match[1]);
      const b = Number(ipv4Match[2]);
      if (isBlockedIpv4Tuple(a, b)) return false;
    }
    if (host.includes(':') && isBlockedIpv6(host)) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function validatePasswordStrength(
  password: string,
  emailOrName = '',
  opts?: { mfaEnabled?: boolean }
): string | null {
  const minLen = opts?.mfaEnabled ? 8 : 15;
  if (typeof password !== 'string' || password.length < minLen || password.length > 128) {
    return opts?.mfaEnabled
      ? 'With two-step verification enabled, use a passphrase of 8–128 characters (spaces and Unicode allowed).'
      : 'Use a passphrase of 15–128 characters (spaces and Unicode allowed; no special symbol rules required).';
  }
  const normalized = password.trim().toLowerCase();
  if (COMMON_PASSWORDS.has(normalized)) {
    return 'This passphrase appears in common password lists. Choose a unique passphrase.';
  }
  if (/^(.)\1{7,}$/.test(password)) {
    return 'Avoid repeating the same character. Choose a unique passphrase.';
  }
  const localPart = emailOrName.split('@')[0]?.toLowerCase() ?? '';
  if (localPart.length >= 3 && normalized.includes(localPart)) {
    return 'Passphrase must not contain your email or username.';
  }
  return null;
}

const safeTextLine = (min: number, max: number) =>
  z
    .string()
    .transform((v) => stripUnsafeChars(v, false))
    .pipe(z.string().min(min).max(max));

const safeTextBlock = (min: number, max: number) =>
  z
    .string()
    .transform((v) => stripUnsafeChars(v, true))
    .pipe(z.string().min(min).max(max))
    .superRefine((val, ctx) => {
      const violation = containsSensitiveIdentifier(val);
      if (violation) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: violation });
      }
    });

export const emailSchema = z
  .string()
  .transform(normalizeEmail)
  .pipe(
    z
      .string()
      .max(254)
      .email()
      .regex(RX.email, 'Enter a valid email address.')
      .refine((v) => {
        const local = v.split('@')[0] ?? '';
        return !local.startsWith('.') && !local.endsWith('.') && !local.includes('..');
      }, 'Enter a valid email address.')
  );

export const registerSchema = z
  .object({
    email: emailSchema,
    password: z.string().min(15, 'Use a passphrase of at least 15 characters.').max(128),
    fullName: safeTextLine(2, 80).refine((v) => RX.personName.test(v), 'Enter a valid full name.'),
    accountType: z.enum(['employee', 'external_reporter']).default('employee'),
    requestedRole: z.enum(ROLE_NAMES).optional(),
    department: safeTextLine(2, 80).optional(),
  })
  .strict();

export const loginSchema = z
  .object({
    email: emailSchema,
    password: z.string().min(1).max(128),
  })
  .strict();

export const claimAdminSchema = z
  .object({
    password: z.string().min(15, 'Use a passphrase of at least 15 characters.').max(128),
    setupSecret: z.string().min(1).max(256).optional(),
    applyToDemoUsers: z.boolean().optional(),
  })
  .strict();

export const otpRequestSchema = z
  .object({
    email: emailSchema,
    purpose: z.enum(['login_otp', 'password_reset']).default('login_otp'),
  })
  .strict();

export const otpVerifySchema = z
  .object({
    email: emailSchema,
    code: z.string().regex(/^\d{6}$/, 'Enter the 6-digit verification code.'),
    purpose: z.enum(['login_otp']).default('login_otp'),
  })
  .strict();

export const stepUpSchema = z
  .object({
    password: z.string().min(1).max(128).optional(),
    totpCode: z.string().regex(/^\d{6}$/).optional(),
    firebaseIdToken: z.string().min(20).max(8192).optional(),
  })
  .strict()
  .refine(
    (v) => Boolean(v.password || v.totpCode || v.firebaseIdToken),
    'Provide your password, 6-digit authenticator code, or Google verification.'
  );

export const createIncidentSchema = z
  .object({
    title: safeTextLine(5, 120).refine((v) => RX.title.test(v), 'Title must be 5–120 characters without angle brackets.'),
    description: safeTextBlock(20, 5000),
    category: z.enum(INCIDENT_CATEGORIES),
    affectedAsset: safeTextLine(2, 100).refine((v) => RX.assetName.test(v), 'Invalid affected asset identifier.'),
    discoveryTime: z.string().datetime({ offset: true }).or(z.string().min(10)),
    contactInfo: safeTextLine(3, 120).optional(),
    suggestedSeverity: z.enum(SEVERITY_LEVELS).optional(),
    isConfidential: z.boolean().default(false),
    involvesRegulatedData: z.boolean().default(false),
    legalImpact: z.boolean().default(false),
    idempotencyKey: safeTextLine(8, 120).optional(),
  })
  .strict();

export const triageSchema = z
  .object({
    category: z.enum(INCIDENT_CATEGORIES),
    severity: z.enum(SEVERITY_LEVELS),
    reason: safeTextBlock(5, 500),
    involvesRegulatedData: z.boolean().optional(),
    legalImpact: z.boolean().optional(),
  })
  .strict();

export const assignSchema = z
  .object({
    ownerId: z.string().regex(RX.uuid, 'Valid responder ID is required.'),
    ownerTeam: safeTextLine(2, 80).optional(),
    reason: safeTextBlock(5, 500),
  })
  .strict();

export const rejectSchema = z
  .object({
    reason: safeTextBlock(10, 500),
  })
  .strict();

export const linkDuplicateSchema = z
  .object({
    originalIncidentId: z.string().regex(RX.uuid),
    reason: safeTextBlock(5, 500),
  })
  .strict();

export const transitionSchema = z
  .object({
    toStatus: z.enum(INCIDENT_STATUSES),
    reason: safeTextBlock(5, 500),
    rowVersion: z.number().int().positive().optional(),
  })
  .strict();

export const noteSchema = z
  .object({
    kind: z.enum(ACTION_TYPES),
    body: safeTextBlock(5, 3000),
    correctsId: z.string().regex(RX.uuid).optional(),
  })
  .strict();

export const responseActionSchema = z
  .object({
    type: z.enum(['containment', 'remediation', 'recovery']),
    description: safeTextBlock(8, 1000),
    affectsLiveSystem: z.boolean().default(false),
  })
  .strict();

export const actionDecisionSchema = z
  .object({
    decision: z.enum(['approved', 'denied']),
    reason: safeTextBlock(5, 500),
  })
  .strict();

export const recoveryResultSchema = z
  .object({
    source: z.enum(['manual', 'backup_system']).default('manual'),
    status: z.enum(['verified_success', 'failed']),
    systemName: safeTextLine(2, 100),
    notes: safeTextBlock(3, 500).optional(),
  })
  .strict();

export const closeIncidentSchema = z
  .object({
    summary: safeTextBlock(15, 3000),
    rootCause: safeTextBlock(10, 2000),
    verificationResult: safeTextBlock(5, 1000),
  })
  .strict();

export const reopenIncidentSchema = z
  .object({
    reason: safeTextBlock(10, 500),
  })
  .strict();

export const postIncidentReviewSchema = z
  .object({
    body: safeTextBlock(20, 4000),
  })
  .strict();

export const legalDecisionSchema = z
  .object({
    notificationNeeded: z.boolean(),
    note: safeTextBlock(5, 1000),
  })
  .strict();

export const sharingApprovalSchema = z
  .object({
    sharingLevel: z.enum(['internal_restricted', 'regulator_only', 'external_partner']),
    recipientLabel: safeTextLine(3, 120),
  })
  .strict();

export const threatIntelSchema = z
  .object({
    indicator: safeTextLine(3, 2048),
    indicatorType: z.enum(['ip', 'domain', 'url', 'sha256']),
  })
  .strict();

export const adminCreateUserSchema = z
  .object({
    email: emailSchema,
    fullName: safeTextLine(2, 80).refine((v) => RX.personName.test(v), 'Invalid person name.'),
    department: safeTextLine(2, 80),
    jobTitle: safeTextLine(2, 80),
    roles: z.array(z.enum(ROLE_NAMES)).min(1).max(3),
    password: z.string().min(12).max(128),
    reason: safeTextBlock(5, 300),
  })
  .strict();

export const adminUpdateUserSchema = z
  .object({
    isActive: z.boolean().optional(),
    isVerifiedExternal: z.boolean().optional(),
    roles: z.array(z.enum(ROLE_NAMES)).min(1).max(3).optional(),
    reason: safeTextBlock(5, 300),
  })
  .strict();

export const adminSetPasswordSchema = z
  .object({
    password: z.string().min(12).max(128),
    reason: safeTextBlock(5, 300),
    revokeOtherSessions: z.boolean().default(true),
  })
  .strict();

export const adminSetEmailSchema = z
  .object({
    email: emailSchema,
    reason: safeTextBlock(5, 300),
    revokeOtherSessions: z.boolean().default(false),
  })
  .strict();

export const adminBulkPasswordSchema = z
  .object({
    password: z.string().min(12).max(128),
    reason: safeTextBlock(5, 300),
  })
  .strict();

export const adminUserReasonSchema = z
  .object({
    reason: safeTextBlock(5, 300),
  })
  .strict();

export const updateProfileSchema = z
  .object({
    fullName: safeTextLine(2, 80).refine((v) => RX.personName.test(v)).optional(),
    displayName: safeTextLine(2, 50).optional(),
    department: safeTextLine(2, 80).optional(),
    jobTitle: safeTextLine(2, 80).optional(),
    themePref: z.enum(['light', 'dark', 'system']).optional(),
    notificationPref: z
      .object({
        email: z.boolean(),
        inApp: z.boolean(),
      })
      .strict()
      .optional(),
  })
  .strict();

export const updatePrivacySchema = z
  .object({
    profileVisibility: z.enum(['everyone', 'team', 'nobody']),
    hideEmailFromDirectory: z.boolean(),
    hideOnlineStatus: z.boolean(),
    readReceipts: z.boolean(),
    chatRetentionDays: z.union([z.literal(7), z.literal(30), z.literal(90), z.literal(365)]),
    appLockMinutes: z.union([z.literal(0), z.literal(5), z.literal(15), z.literal(30)]),
  })
  .strict();

export const supportChatSchema = z
  .object({
    message: safeTextLine(1, 1000),
    currentScreen: safeTextLine(1, 80).optional(),
  })
  .strict();

/**
 * Shared OOP validation facade used by both client forms and backend routes.
 */
export class InputValidator {
  public static readonly patterns = RX;

  public hasUnsafeChars(input: string): boolean {
    return hasUnsafeChars(input);
  }

  public isSafeReturnPath(raw: string): boolean {
    return isSafeReturnPath(raw);
  }

  public stripUnsafeChars(input: string, allowNewlines = false): string {
    return stripUnsafeChars(input, allowNewlines);
  }

  public normalizeEmail(raw: string): string {
    return normalizeEmail(raw);
  }

  public isDisposableEmail(email: string): boolean {
    return isDisposableEmail(email);
  }

  public passesLuhnCheck(digits: string): boolean {
    return passesLuhnCheck(digits);
  }

  public containsSensitiveIdentifier(text: string): string | null {
    return containsSensitiveIdentifier(text);
  }

  public validateSafeHttpUrl(raw: string): boolean {
    return validateSafeHttpUrl(raw);
  }

  public validatePasswordStrength(password: string, emailOrName = ''): string | null {
    return validatePasswordStrength(password, emailOrName);
  }

  public parseOrThrow<T>(schema: z.ZodType<T>, input: unknown): T {
    const result = schema.safeParse(input);
    if (!result.success) {
      throw new Error(result.error.issues[0]?.message ?? 'Invalid input.');
    }
    return result.data;
  }
}

export const defaultInputValidator = new InputValidator();

