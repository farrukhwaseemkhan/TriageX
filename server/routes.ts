import crypto from 'node:crypto';
import fs from 'node:fs';
import express, { type Request, type Response, type Router } from 'express';
import QRCode from 'qrcode';
import { z } from 'zod';
import {
  CATEGORY_LABELS,
  ROLE_LABELS,
  STATUS_LABELS,
  type AdminUserRecord,
  type AuditEntry,
  type IncidentCategory,
  type IncidentDetail,
  type IncidentStatus,
  type IncidentSummary,
  type IndicatorReputation,
  type IndicatorType,
  type RoleName,
  type SeverityLevel,
  type SourceType,
  type ThreatFeedItem,
  type ThreatVectorItem,
  type UserProfile,
} from '../src/shared/types.ts';
import {
  RX,
  actionDecisionSchema,
  adminBulkPasswordSchema,
  adminCreateUserSchema,
  adminSetEmailSchema,
  adminSetPasswordSchema,
  adminUpdateUserSchema,
  adminUserReasonSchema,
  assignSchema,
  claimAdminSchema,
  closeIncidentSchema,
  createIncidentSchema,
  isDisposableEmail,
  legalDecisionSchema,
  linkDuplicateSchema,
  loginSchema,
  noteSchema,
  otpRequestSchema,
  otpVerifySchema,
  postIncidentReviewSchema,
  recoveryResultSchema,
  registerSchema,
  rejectSchema,
  reopenIncidentSchema,
  responseActionSchema,
  sharingApprovalSchema,
  stepUpSchema,
  supportChatSchema,
  threatIntelSchema,
  transitionSchema,
  triageSchema,
  updatePrivacySchema,
  updateProfileSchema,
  isPlaceholderEmail,
  validatePasswordStrength,
  validateSafeHttpUrl,
} from '../src/shared/validation.ts';
import {
  canDownloadEvidenceFile,
  canManageEvidenceAccess,
  canUserAccessIncidentStrict,
  getCaseEvidenceAccessLevel,
} from './access_control.ts';
import {
  appendAuditLog,
  checkPersistentRateLimit as checkRateLimit,
  db,
  flushDatabaseWal,
  getPolicyValue,
  nextIncidentDisplayId,
  verifyAuditHashChain,
} from './db.ts';
import {
  ensureCloudSqlHydrated,
  safeSyncDirectory,
  safeSyncPolicies,
  safeSyncUser,
} from '../src/db/sync.ts';
import { EmailOutboxService } from './mailer.ts';
import { createSecOpsRouter } from './securityoperations/routes.ts';
import path from 'node:path';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth as getFirebaseAdminAuth } from 'firebase-admin/auth';
import {
  generateSupportAssistantReply,
  getAiConfigurationStatus,
  suggestTriageForIncident,
  summarizeIncidentForRole,
} from './gemini.ts';
import { generateIncidentPdfBuffer } from './pdfReport.ts';
import { canSeeConfidentialReporter, getRoleCapabilitiesSummary, hasPermission } from './permissions.ts';
import { defaultRealtimeHub } from './realtime.ts';
import { CimsServiceContainer } from './services/AppServices.ts';
import {
  canApproveAction,
  canAssign,
  canClose,
  canReopen,
  canSetSeverity,
  canTransition,
  canTriage,
  computeTriageDueAt,
  isDuplicateCandidate,
  maskReporter,
} from './rules.ts';
import {
  PROJECT_ROOT,
  buildOtpAuthUri,
  constantTimeEqual,
  generateOtpCode,
  generateRecoveryCodes,
  generateSessionToken,
  generateTotpSecret,
  hashOtpCode,
  hashPassword,
  hmacSha256Hex,
  resolveEvidencePath,
  sha256Hex,
  validateEvidenceUpload,
  verifyPassword,
  verifyTotpCode,
} from './security.ts';
import { createAccessGovernanceBundle, mountAccessGovernanceRoutes } from './accessgovernance/actions.ts';
import { canAssignIncidentSeverityToResponder } from './accessgovernance/policy.ts';

const defaultEmailOutbox = new EmailOutboxService(db);
const PRIVILEGED_MFA_ROLES = new Set<RoleName>(['system_admin', 'it_admin', 'security_manager']);

interface AuthSessionContext {
  sessionId: string;
  userId: string;
  user: UserProfile;
  roles: RoleName[];
  stepUpUntil: string | null;
}

let cachedFirebaseAdminApp: ReturnType<typeof initializeApp> | null = null;

function getFirebaseAdminApp() {
  if (cachedFirebaseAdminApp) return cachedFirebaseAdminApp;
  const cfgPath = path.resolve(PROJECT_ROOT, 'firebase-applet-config.json');
  if (!fs.existsSync(cfgPath)) return null;
  try {
    const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as { projectId?: string };
    if (!cfg.projectId || cfg.projectId === 'remixed-project-id') return null;
    cachedFirebaseAdminApp = getApps().length ? getApp() : initializeApp({ projectId: cfg.projectId });
    return cachedFirebaseAdminApp;
  } catch {
    return null;
  }
}

function getClientIpHash(req: Request): string {
  const rawIp = req.ip || req.socket.remoteAddress || 'unknown';
  return sha256Hex(rawIp).slice(0, 16);
}

function getUserRoles(userId: string): RoleName[] {
  const rows = db.prepare('SELECT role FROM user_roles WHERE user_id = ?').all(userId) as Array<{ role: RoleName }>;
  return rows.map((r) => r.role);
}

function loadUserProfile(userId: string): UserProfile | null {
  const row = db
    .prepare(
      `SELECT id, email, full_name, display_name, department, job_title, avatar_url,
              theme_pref, notification_pref, privacy_prefs, is_active, email_verified,
              is_verified_external, mfa_enabled, requested_role,
              CASE WHEN password_hash IS NOT NULL THEN 1 ELSE 0 END as has_password,
              created_at
       FROM users WHERE id = ?`
    )
    .get(userId) as
    | {
        id: string;
        email: string;
        full_name: string;
        display_name: string;
        department: string;
        job_title: string;
        avatar_url: string | null;
        theme_pref: 'light' | 'dark' | 'system';
        notification_pref: string;
        privacy_prefs: string;
        is_active: number;
        email_verified: number;
        is_verified_external: number;
        mfa_enabled: number;
        requested_role: RoleName | null;
        has_password: number;
        created_at: string;
      }
    | undefined;
  if (!row) return null;
  const roles = getUserRoles(row.id);
  const mfaEnabled = row.mfa_enabled === 1;
  return {
    id: row.id,
    email: row.email,
    fullName: row.full_name,
    displayName: row.display_name,
    department: row.department,
    jobTitle: row.job_title,
    avatarUrl: row.avatar_url,
    themePref: row.theme_pref,
    notificationPref: JSON.parse(row.notification_pref),
    privacyPrefs: JSON.parse(row.privacy_prefs),
    isActive: row.is_active === 1,
    emailVerified: row.email_verified === 1,
    isVerifiedExternal: row.is_verified_external === 1,
    mfaEnabled,
    mfaEnrollmentRequired: !mfaEnabled && roles.some((r) => PRIVILEGED_MFA_ROLES.has(r)),
    hasPassword: row.has_password === 1,
    hasPlaceholderEmail: isPlaceholderEmail(row.email),
    requestedRole: row.requested_role ?? null,
    roles,
    createdAt: row.created_at,
  };
}

function extractBearerOrCookieToken(req: Request): { token: string | null; viaCookie: boolean } {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token) return { token, viaCookie: false };
  }
  const cookieToken = req.cookies?.cims_session;
  if (typeof cookieToken === 'string' && cookieToken.length > 0) {
    return { token: cookieToken, viaCookie: true };
  }
  return { token: null, viaCookie: false };
}

function resolveSession(req: Request): AuthSessionContext | null {
  const { token, viaCookie } = extractBearerOrCookieToken(req);
  if (!token) return null;

  // CSRF Origin check when authenticating via cookie on state-changing HTTP methods
  if (viaCookie && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    const origin = req.headers.origin;
    const host = req.headers['x-forwarded-host'] || req.headers.host;
    if (origin && host) {
      try {
        const originHost = new URL(origin).host;
        const expectedHost = Array.isArray(host) ? host[0] : host;
        if (originHost !== expectedHost) {
          return null;
        }
      } catch {
        return null;
      }
    }
  }

  const tokenHash = sha256Hex(token);
  const sess = db
    .prepare(
      `SELECT id, user_id, mfa_verified, step_up_until, last_active_at, expires_at, revoked_at
       FROM sessions WHERE token_hash = ?`
    )
    .get(tokenHash) as
    | {
        id: string;
        user_id: string;
        mfa_verified: number;
        step_up_until: string | null;
        last_active_at: string;
        expires_at: string;
        revoked_at: string | null;
      }
    | undefined;

  if (!sess || sess.revoked_at) return null;
  const nowMs = Date.now();
  if (new Date(sess.expires_at).getTime() <= nowMs) return null;

  const idleMin = getPolicyValue<number>('idle_timeout_min', 15);
  if (nowMs - new Date(sess.last_active_at).getTime() > idleMin * 60_000) {
    db.prepare('UPDATE sessions SET revoked_at = ? WHERE id = ?').run(new Date().toISOString(), sess.id);
    return null;
  }

  const user = loadUserProfile(sess.user_id);
  if (!user || !user.isActive) return null;
  if (user.mfaEnabled && sess.mfa_verified !== 1) return null;

  db.prepare('UPDATE sessions SET last_active_at = ? WHERE id = ?').run(new Date().toISOString(), sess.id);

  return {
    sessionId: sess.id,
    userId: user.id,
    user,
    roles: user.roles,
    stepUpUntil: sess.step_up_until,
  };
}

function issueSessionForUser(params: {
  req: Request;
  res: Response;
  userId: string;
  mfaVerified: boolean;
  stepUpMinutes?: number;
}): string {
  const token = generateSessionToken();
  const tokenHash = sha256Hex(token);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 12 * 3600_000).toISOString();
  const stepUpUntil = params.stepUpMinutes ? new Date(now.getTime() + params.stepUpMinutes * 60_000).toISOString() : null;
  const ua = String(params.req.headers['user-agent'] ?? 'Browser').slice(0, 140);
  const deviceLabel = ua.includes('Mobile') ? 'Mobile Browser' : 'Desktop Browser';

  db.prepare(
    `INSERT INTO sessions (id, token_hash, user_id, ip_hash, user_agent, device_label, mfa_verified, step_up_until, last_active_at, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    crypto.randomUUID(),
    tokenHash,
    params.userId,
    getClientIpHash(params.req),
    ua,
    deviceLabel,
    params.mfaVerified ? 1 : 0,
    stepUpUntil,
    now.toISOString(),
    expiresAt,
    now.toISOString()
  );

  params.res.cookie('cims_session', token, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    partitioned: true,
    path: '/',
    maxAge: 12 * 3600_000,
  });

  return token;
}

function requireAuth(req: Request, res: Response): AuthSessionContext | null {
  const ctx = resolveSession(req);
  if (!ctx) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return null;
  }
  return ctx;
}

function requireStepUp(ctx: AuthSessionContext, res: Response): boolean {
  if (!ctx.stepUpUntil || new Date(ctx.stepUpUntil).getTime() <= Date.now()) {
    res.status(403).json({
      code: 'STEP_UP_REQUIRED',
      error: 'Please re-confirm your password or authenticator code to authorize this action.',
    });
    return false;
  }
  return true;
}

function createNotification(params: {
  incidentId: string | null;
  recipientId: string;
  event: string;
  message: string;
  channel?: 'in_app' | 'email';
}): void {
  const notifier = db.prepare('SELECT enabled, status FROM connectors WHERE name = ?').get('notifier') as
    | { enabled: number; status: string }
    | undefined;
  const channel = params.channel ?? 'in_app';
  const failed = channel === 'email' && notifier && (notifier.enabled === 0 || notifier.status === 'unavailable');

  try {
    db.prepare(
      `INSERT INTO notifications (id, incident_id, recipient_id, event, message, channel, status, attempts, last_error_safe, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
    ).run(
      crypto.randomUUID(),
      params.incidentId,
      params.recipientId,
      params.event,
      params.message,
      channel,
      failed ? 'failed' : 'delivered',
      failed ? 'Notification connector temporarily unavailable (queued for retry).' : null,
      new Date().toISOString()
    );
  } catch {
    // NFR-24: notification failure never breaks incident workflow
  }
}

function isDemoOutboxEnabled(): boolean {
  return process.env.NODE_ENV !== 'production' && process.env.ENABLE_DEMO_OUTBOX === 'true';
}

function recordSimulatedEmail(toEmail: string, subject: string, bodyPreview: string, otpDemoHint: string | null = null): void {
  const cleanTo = toEmail.toLowerCase();
  // Never store plaintext one-time codes unless demo outbox is explicitly enabled outside production.
  const persistedHint = isDemoOutboxEnabled() ? otpDemoHint : null;
  db.prepare(
    'INSERT INTO simulated_emails (id, to_email, subject, body_preview, otp_demo_hint, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(crypto.randomUUID(), cleanTo, subject, bodyPreview, persistedHint, new Date().toISOString());

  if (!isPlaceholderEmail(cleanTo)) {
    const bodyWithCode = otpDemoHint ? `${bodyPreview}\n\nCode: ${otpDemoHint}` : bodyPreview;
    defaultEmailOutbox.enqueue({
      toEmail: cleanTo,
      subject,
      templateKind: subject.toLowerCase().includes('reset')
        ? 'password_reset'
        : otpDemoHint
        ? 'otp'
        : subject.toLowerCase().includes('welcome')
        ? 'welcome'
        : 'security_alert',
      headingEn: subject,
      bodyEn: bodyWithCode,
    });
    void defaultEmailOutbox.processDue(5).catch(() => {});
  }
}

function buildIncidentSummaryRow(raw: Record<string, unknown>, viewer: AuthSessionContext): IncidentSummary {
  const incidentId = String(raw.id);
  const reporterId = String(raw.reporter_id);
  const ownerId = raw.owner_id ? String(raw.owner_id) : null;
  const isConfidential = Number(raw.is_confidential) === 1;
  const canSeeReporter = canSeeConfidentialReporter(viewer.roles, viewer.userId, {
    isConfidential,
    reporterId,
    ownerId,
  });

  const masked = maskReporter({
    isConfidential,
    canView: canSeeReporter,
    fullName: String(raw.reporter_name ?? 'Unknown'),
    email: String(raw.reporter_email ?? ''),
  });

  const status = String(raw.status) as IncidentStatus;
  const triageDueAt = String(raw.triage_due_at);
  const triageOverdue =
    (status === 'reported' || status === 'triage') && new Date(triageDueAt).getTime() < Date.now();

  const dupWindowMin = getPolicyValue<number>('duplicate_window_minutes', 120);
  const otherSameAsset = db
    .prepare('SELECT id, discovery_time FROM incidents WHERE id != ? AND affected_asset = ? AND category = ? AND duplicate_of IS NULL')
    .all(incidentId, String(raw.affected_asset), String(raw.category)) as Array<{ id: string; discovery_time: string }>;

  let probableDuplicateCount = 0;
  for (const other of otherSameAsset) {
    if (
      isDuplicateCandidate({
        assetA: String(raw.affected_asset),
        categoryA: String(raw.category) as IncidentCategory,
        discoveryA: String(raw.discovery_time),
        assetB: String(raw.affected_asset),
        categoryB: String(raw.category) as IncidentCategory,
        discoveryB: other.discovery_time,
        windowMinutes: dupWindowMin,
      })
    ) {
      probableDuplicateCount++;
    }
  }

  const escRow = db
    .prepare('SELECT COUNT(*) as c FROM escalations WHERE incident_id = ? AND acknowledged_at IS NULL')
    .get(incidentId) as { c: number };

  return {
    id: incidentId,
    displayId: String(raw.display_id),
    title: String(raw.title),
    description: String(raw.description),
    category: String(raw.category) as IncidentCategory,
    severity: (raw.severity as SeverityLevel | null) ?? null,
    suggestedSeverity: (raw.suggested_severity as SeverityLevel | null) ?? null,
    status,
    affectedAsset: String(raw.affected_asset),
    discoveryTime: String(raw.discovery_time),
    sourceType: String(raw.source_type) as SourceType,
    externalRef: raw.external_ref ? String(raw.external_ref) : null,
    reporterId: canSeeReporter ? reporterId : 'redacted',
    reporterName: masked.reporterName,
    reporterEmail: masked.reporterEmail,
    isConfidential,
    ownerId,
    ownerName: raw.owner_name ? String(raw.owner_name) : null,
    ownerTeam: raw.owner_team ? String(raw.owner_team) : null,
    wingTeamId: raw.wing_team_id ? String(raw.wing_team_id) : null,
    triageDueAt,
    triagedAt: raw.triaged_at ? String(raw.triaged_at) : null,
    closedAt: raw.closed_at ? String(raw.closed_at) : null,
    involvesRegulatedData: Number(raw.involves_regulated_data) === 1,
    legalImpact: Number(raw.legal_impact) === 1,
    duplicateOf: raw.duplicate_of ? String(raw.duplicate_of) : null,
    duplicateOfDisplayId: raw.dup_display_id ? String(raw.dup_display_id) : null,
    rejectionReason: raw.rejection_reason ? String(raw.rejection_reason) : null,
    rowVersion: Number(raw.row_version),
    createdAt: String(raw.created_at),
    triageOverdue,
    probableDuplicateCount,
    escalationPending: escRow.c > 0,
  };
}

function canUserAccessIncident(viewer: AuthSessionContext, raw: Record<string, unknown>): boolean {
  return canUserAccessIncidentStrict(db, {
    userId: viewer.userId,
    roles: viewer.roles,
    isVerifiedExternal: viewer.user.isVerifiedExternal,
  }, raw);
}

function csvCell(val: unknown): string {
  const s = String(val ?? '');
  const neutralized = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

export interface VerifiedFirebaseToken {
  uid: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  firebase?: { sign_in_provider?: string };
}

export interface ApiRouterOptions {
  verifyFirebaseIdToken?: (idToken: string) => Promise<VerifiedFirebaseToken>;
}

export function createApiRouter(options?: ApiRouterOptions): Router {
  const router = express.Router();

  // Lazily hydrate local SQLite from Cloud SQL PostgreSQL on the first API request (no eager startup probes).
  router.use((req, _res, next) => {
    if (req.path === '/health') return next();
    void ensureCloudSqlHydrated(db)
      .catch((err) => {
        console.error('Cloud SQL lazy hydration failed:', err);
      })
      .finally(() => next());
  });

  const govBundle = createAccessGovernanceBundle({
    db,
    fx: {
      audit: appendAuditLog,
      notify: ({ recipientId, event, message, email, emailSubject, tokenHint }) => {
        createNotification({
          incidentId: null,
          recipientId,
          event,
          message,
          channel: 'in_app',
        });
        if (email) {
          recordSimulatedEmail(email, emailSubject ?? 'TriageX Access Governance Notice', message, tokenHint ?? null);
          createNotification({
            incidentId: null,
            recipientId,
            event,
            message,
            channel: 'email',
          });
        }
      },
      onSessionsRefresh: (userId) => {
        db.prepare('UPDATE sessions SET last_active_at = ? WHERE user_id = ? AND revoked_at IS NULL').run(
          new Date().toISOString(),
          userId
        );
      },
    },
  });

  mountAccessGovernanceRoutes({
    router,
    db,
    bundle: govBundle,
    requireAuth: (req, res) => {
      const ctx = requireAuth(req, res);
      if (!ctx) return null;
      return {
        sessionId: ctx.sessionId,
        userId: ctx.userId,
        roles: ctx.roles,
        stepUpUntil: ctx.stepUpUntil,
      };
    },
    getClientIpHash,
  });

  // 1. Auth & Bootstrap
  router.get('/auth/bootstrap-status', (_req, res) => {
    const adminRow = db
      .prepare('SELECT password_hash FROM users WHERE id = ?')
      .get('11111111-1111-4111-8111-111111111101') as
      | { password_hash: string | null }
      | undefined;
    const needsAdminClaim = !adminRow?.password_hash;
    res.json({
      needsAdminClaim,
      setupSecretRequired: needsAdminClaim,
      maintenanceReadOnly: getPolicyValue<boolean>('maintenance_read_only', false),
    });
  });

  // Public aggregate runtime counts only — never returns case records, IDs, titles, severities, owners, or user data.
  router.get('/public/stats', (req, res) => {
    const rl = checkRateLimit(`pubstats:${getClientIpHash(req)}`, 120, 60_000);
    if (!rl.allowed) return res.status(429).json({ error: 'Too many requests. Please wait.' });

    const rows = db
      .prepare('SELECT status, COUNT(*) AS count FROM incidents GROUP BY status')
      .all() as Array<{ status: string; count: number }>;

    const counts: Record<string, number> = {};
    let total = 0;
    for (const row of rows) {
      const n = Number(row.count) || 0;
      counts[row.status] = n;
      total += n;
    }

    const inQueue = (counts.reported ?? 0) + (counts.triage ?? 0) + (counts.assigned ?? 0);
    const underInvestigation = (counts.investigating ?? 0) + (counts.contained ?? 0);
    const solved = (counts.resolved ?? 0) + (counts.closed ?? 0);

    res.json({
      reported: total,
      inQueue,
      underInvestigation,
      solved,
      updatedAt: new Date().toISOString(),
    });
  });

  router.post('/auth/claim-admin', (req, res) => {
    const rl = checkRateLimit(`claim:${getClientIpHash(req)}`, 10, 15 * 60_000);
    if (!rl.allowed) return res.status(429).json({ error: 'Too many requests. Please wait.' });

    const adminRow = db
      .prepare('SELECT id, email, password_hash FROM users WHERE id = ?')
      .get('11111111-1111-4111-8111-111111111101') as
      | { id: string; email: string; password_hash: string | null }
      | undefined;

    if (!adminRow || adminRow.password_hash) {
      return res.status(409).json({ error: 'Workspace administrator has already been claimed.' });
    }

    const parsed = claimAdminSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid input.' });
    }

    const configuredSecret = (process.env.ADMIN_SETUP_SECRET ?? '').trim();
    if (!configuredSecret) {
      return res.status(403).json({
        error: 'Initial workspace claim is locked until ADMIN_SETUP_SECRET is configured on the server.',
      });
    }
    const providedSecret = (parsed.data.setupSecret ?? '').trim();
    const expectedHash = crypto.createHash('sha256').update(configuredSecret, 'utf8').digest();
    const providedHash = crypto.createHash('sha256').update(providedSecret, 'utf8').digest();
    if (!providedSecret || !crypto.timingSafeEqual(expectedHash, providedHash)) {
      appendAuditLog({
        actorId: null,
        actorType: 'user',
        action: 'admin_claim_rejected',
        targetType: 'user',
        targetId: adminRow.id,
        outcome: 'denied',
        reason: 'Invalid or missing setup secret during workspace claim.',
        ipHash: getClientIpHash(req),
      });
      return res.status(403).json({ error: 'Invalid setup secret.' });
    }

    const strengthErr = validatePasswordStrength(parsed.data.password, adminRow.email);
    if (strengthErr) {
      return res.status(400).json({ error: strengthErr });
    }

    const hashed = hashPassword(parsed.data.password);
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashed, adminRow.id);

    if (parsed.data.applyToDemoUsers && process.env.NODE_ENV !== 'production') {
      db.prepare('UPDATE users SET password_hash = ? WHERE password_hash IS NULL').run(hashed);
    }

    const token = issueSessionForUser({ req, res, userId: adminRow.id, mfaVerified: true, stepUpMinutes: 5 });
    appendAuditLog({
      actorId: adminRow.id,
      actorType: 'user',
      action: 'admin_workspace_claimed',
      targetType: 'user',
      targetId: adminRow.id,
      outcome: 'success',
      reason: 'Initial administrator password configured.',
      ipHash: getClientIpHash(req),
    });

    flushDatabaseWal();
    void safeSyncUser(db, adminRow.id);
    return res.json({ token, user: loadUserProfile(adminRow.id) });
  });

  router.post('/auth/register', (req, res) => {
    const rl = checkRateLimit(`reg:${getClientIpHash(req)}`, 10, 15 * 60_000);
    if (!rl.allowed) return res.status(429).json({ error: 'Too many registration requests. Please try later.' });

    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid registration data.' });
    }

    const { email, password, fullName, accountType, requestedRole, department } = parsed.data;
    if (requestedRole === 'system_admin' || requestedRole === 'security_manager') {
      return res.status(403).json({
        code: 'FORBIDDEN_ROLE_REQUEST',
        error: 'System Administrator and Security Manager / CISO can never be requested during registration.',
      });
    }
    const strengthErr = validatePasswordStrength(password, email);
    if (strengthErr) {
      return res.status(400).json({ error: strengthErr });
    }
    if (accountType === 'employee' && isDisposableEmail(email)) {
      return res.status(400).json({ error: 'Disposable email addresses are not permitted for employee accounts.' });
    }

    const genericSuccessMessage =
      'If this email can be registered, we sent a verification message. Role assignments are reviewed by a System Administrator or IT / ID Administrator.';
    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email) as { id: string } | undefined;
    if (existing) {
      // Anti-enumeration: identical message, no second email sent
      appendAuditLog({
        actorId: null,
        actorType: 'user',
        action: 'registration_duplicate_blocked',
        targetType: 'user',
        targetId: sha256Hex(email).slice(0, 16),
        outcome: 'denied',
        reason: 'Email already registered.',
        ipHash: getClientIpHash(req),
      });
      return res.status(200).json({ message: genericSuccessMessage });
    }

    const userId = crypto.randomUUID();
    const now = new Date().toISOString();
    const isExternalRegistration = accountType === 'external_reporter' || requestedRole === 'external_reporter';
    const assignedRole: RoleName = isExternalRegistration ? 'external_reporter' : 'employee';
    const pendingRequestedRole: RoleName | null =
      requestedRole && requestedRole !== assignedRole ? requestedRole : null;

    try {
      db.prepare(
        `INSERT INTO users (id, email, password_hash, full_name, display_name, department, job_title, is_active, email_verified, is_verified_external, requested_role, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, 0, ?, ?)`
      ).run(
        userId,
        email,
        hashPassword(password),
        fullName,
        fullName.split(' ')[0] || fullName,
        department ?? (isExternalRegistration ? 'External Partner' : 'Operations'),
        isExternalRegistration ? 'External Reporter' : 'Employee',
        pendingRequestedRole,
        now
      );

      db.prepare('INSERT INTO user_roles (user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?)').run(
        userId,
        assignedRole,
        userId,
        now
      );

      if (pendingRequestedRole) {
        db.prepare(
          `INSERT INTO handoff_tickets (id, user_id, user_email, summary, status, created_at)
           VALUES (?, ?, ?, ?, 'open', ?)`
        ).run(
          crypto.randomUUID(),
          userId,
          email,
          `Role assignment requested at registration for ${fullName} (${email}): requested ${ROLE_LABELS[pendingRequestedRole]}. Pending assignment by System Administrator or IT / ID Administrator.`,
          now
        );
      }

      recordSimulatedEmail(
        email,
        'Welcome to TriageX',
        pendingRequestedRole
          ? `Your account has been created with standard access while your request for ${ROLE_LABELS[pendingRequestedRole]} awaits assignment by a System Administrator or IT / ID Administrator.`
          : isExternalRegistration
          ? 'Your external reporter account has been created and is pending System Administrator or IT / ID Administrator verification.'
          : 'Your employee account is ready. You can now sign in and submit security reports.'
      );

      appendAuditLog({
        actorId: userId,
        actorType: 'user',
        action: 'user_registered',
        targetType: 'user',
        targetId: userId,
        outcome: 'success',
        reason: pendingRequestedRole
          ? `Self-registration as ${assignedRole}; requested role=${pendingRequestedRole} (awaiting admin assignment).`
          : `Self-registration as ${assignedRole}.`,
        ipHash: getClientIpHash(req),
      });
    } catch {
      // Catch race-condition UNIQUE error cleanly
    }

    return res.status(200).json({ message: genericSuccessMessage });
  });

  router.post('/auth/login', (req, res) => {
    const ipHash = getClientIpHash(req);
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid email or password.' });
    }
    const { email, password } = parsed.data;
    const rl = checkRateLimit(`login:${ipHash}:${email}`, 5, 15 * 60_000);
    const rlIp = checkRateLimit(`login_ip:${ipHash}`, 25, 15 * 60_000);
    if (!rl.allowed || !rlIp.allowed) {
      const wait = Math.max(rl.retryAfterSec, rlIp.retryAfterSec);
      return res.status(429).json({
        error: `Too many sign-in attempts. Please wait ${wait} seconds before trying again.`,
      });
    }

    const userRow = db
      .prepare('SELECT id, email, password_hash, is_active, mfa_enabled, failed_login_attempts, locked_until FROM users WHERE email = ?')
      .get(email) as
      | {
          id: string;
          email: string;
          password_hash: string | null;
          is_active: number;
          mfa_enabled: number;
          failed_login_attempts: number;
          locked_until: string | null;
        }
      | undefined;

    if (!userRow || userRow.is_active === 0) {
      appendAuditLog({
        actorId: null,
        actorType: 'user',
        action: 'sign_in_failed',
        targetType: 'auth',
        targetId: sha256Hex(email).slice(0, 16),
        outcome: 'failed',
        reason: 'Invalid credentials or inactive account.',
        ipHash,
      });
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    if (userRow.locked_until && new Date(userRow.locked_until).getTime() > Date.now()) {
      return res.status(423).json({ error: 'Account temporarily locked due to repeated failed attempts. Try again shortly.' });
    }

    if (!userRow.password_hash) {
      appendAuditLog({
        actorId: userRow.id,
        actorType: 'user',
        action: 'sign_in_failed',
        targetType: 'user',
        targetId: userRow.id,
        outcome: 'failed',
        reason: 'Invalid credentials or inactive account.',
        ipHash,
      });
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    if (!verifyPassword(password, userRow.password_hash)) {
      // Short IP-independent per-account failure bucket so forged IP headers cannot bypass throttling
      // while avoiding long lockouts caused by a stranger's failed attempts.
      const acctRl = checkRateLimit(`login_acct_fail:${email}`, 8, 2 * 60_000);
      const nextFails = userRow.failed_login_attempts + 1;
      const lockUntil = !acctRl.allowed || nextFails >= 8 ? new Date(Date.now() + 2 * 60_000).toISOString() : null;
      db.prepare('UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?').run(
        nextFails,
        lockUntil,
        userRow.id
      );
      db.prepare('INSERT INTO login_history (id, user_id, method, ip_hash, device_label, outcome, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)').run(
        crypto.randomUUID(),
        userRow.id,
        'password',
        ipHash,
        'Browser',
        'failed',
        new Date().toISOString()
      );
      appendAuditLog({
        actorId: userRow.id,
        actorType: 'user',
        action: 'sign_in_failed',
        targetType: 'user',
        targetId: userRow.id,
        outcome: 'failed',
        reason: 'Incorrect password.',
        ipHash,
      });
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    db.prepare('UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?').run(userRow.id);

    if (userRow.mfa_enabled === 1) {
      const pendingToken = generateSessionToken();
      db.prepare(
        `INSERT INTO sessions (id, token_hash, user_id, ip_hash, user_agent, device_label, mfa_verified, last_active_at, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`
      ).run(
        crypto.randomUUID(),
        sha256Hex(pendingToken),
        userRow.id,
        ipHash,
        String(req.headers['user-agent'] ?? 'Browser').slice(0, 120),
        'MFA Pending Session',
        new Date().toISOString(),
        new Date(Date.now() + 10 * 60_000).toISOString(),
        new Date().toISOString()
      );
      return res.json({ requiresMfa: true, mfaTicket: pendingToken });
    }

    const token = issueSessionForUser({ req, res, userId: userRow.id, mfaVerified: true, stepUpMinutes: 5 });
    db.prepare('INSERT INTO login_history (id, user_id, method, ip_hash, device_label, outcome, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)').run(
      crypto.randomUUID(),
      userRow.id,
      'password',
      ipHash,
      'Browser',
      'success',
      new Date().toISOString()
    );
    appendAuditLog({
      actorId: userRow.id,
      actorType: 'user',
      action: 'sign_in_success',
      targetType: 'user',
      targetId: userRow.id,
      outcome: 'success',
      reason: 'Password sign-in.',
      ipHash,
    });

    return res.json({ token, user: loadUserProfile(userRow.id) });
  });

  router.post('/auth/mfa/verify', (req, res) => {
    const ipHash = getClientIpHash(req);
    const ticket = String(req.body?.mfaTicket ?? '');
    const code = String(req.body?.code ?? '').trim();
    if (!ticket || (!/^\d{6}$/.test(code) && !/^[A-F0-9]{4}-[A-F0-9]{4}$/i.test(code))) {
      return res.status(400).json({ error: 'Provide a valid 6-digit authenticator or recovery code.' });
    }

    const rl = checkRateLimit(`mfa:${ipHash}:${sha256Hex(ticket).slice(0, 12)}`, 5, 10 * 60_000);
    if (!rl.allowed) return res.status(429).json({ error: 'Too many verification attempts.' });

    const sess = db
      .prepare('SELECT id, user_id, expires_at, revoked_at FROM sessions WHERE token_hash = ? AND mfa_verified = 0')
      .get(sha256Hex(ticket)) as { id: string; user_id: string; expires_at: string; revoked_at: string | null } | undefined;

    if (!sess || sess.revoked_at || new Date(sess.expires_at).getTime() <= Date.now()) {
      return res.status(401).json({ error: 'MFA verification challenge expired. Please sign in again.' });
    }

    const userRow = db.prepare('SELECT id, totp_secret FROM users WHERE id = ?').get(sess.user_id) as
      | { id: string; totp_secret: string | null }
      | undefined;

    const totpGuard = new CimsServiceContainer(db).totpReplayGuard;
    let verified = false;
    if (userRow?.totp_secret && /^\d{6}$/.test(code)) {
      verified = totpGuard.verifyAndConsume(sess.user_id, userRow.totp_secret, code);
    } else {
      // Check recovery codes
      const codes = db.prepare('SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL').all(sess.user_id) as Array<{
        id: string;
        code_hash: string;
      }>;
      const candHash = sha256Hex(code.toUpperCase());
      const match = codes.find((c) => constantTimeEqual(c.code_hash, candHash));
      if (match) {
        verified = true;
        db.prepare('UPDATE recovery_codes SET used_at = ? WHERE id = ?').run(new Date().toISOString(), match.id);
      }
    }

    if (!verified) {
      appendAuditLog({
        actorId: sess.user_id,
        actorType: 'user',
        action: 'mfa_verify_failed',
        targetType: 'user',
        targetId: sess.user_id,
        outcome: 'failed',
        ipHash,
      });
      return res.status(401).json({ error: 'Invalid verification code.' });
    }

    db.prepare('UPDATE sessions SET revoked_at = ? WHERE id = ?').run(new Date().toISOString(), sess.id);
    const fullToken = issueSessionForUser({ req, res, userId: sess.user_id, mfaVerified: true, stepUpMinutes: 5 });
    db.prepare('INSERT INTO login_history (id, user_id, method, ip_hash, device_label, outcome, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)').run(
      crypto.randomUUID(),
      sess.user_id,
      'totp_mfa',
      ipHash,
      'Browser',
      'success',
      new Date().toISOString()
    );
    appendAuditLog({
      actorId: sess.user_id,
      actorType: 'user',
      action: 'sign_in_success',
      targetType: 'user',
      targetId: sess.user_id,
      outcome: 'success',
      reason: 'Two-step verification succeeded.',
      ipHash,
    });

    return res.json({ token: fullToken, user: loadUserProfile(sess.user_id) });
  });

  router.post('/auth/otp/request', (req, res) => {
    const ipHash = getClientIpHash(req);
    const parsed = otpRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid email.' });
    }
    const { email, purpose } = parsed.data;
    const rl = checkRateLimit(`otp_req:${ipHash}:${email}`, 4, 60_000);
    if (!rl.allowed) {
      return res.status(429).json({ error: `Please wait ${rl.retryAfterSec}s before requesting another code.` });
    }

    const user = db.prepare('SELECT id, email, notification_pref, is_active FROM users WHERE email = ?').get(email) as
      | { id: string; email: string; notification_pref: string; is_active: number }
      | undefined;

    if (user && user.is_active === 1) {
      // Invalidate previous unconsumed codes for this email/purpose
      db.prepare('UPDATE otp_challenges SET consumed_at = ? WHERE email = ? AND purpose = ? AND consumed_at IS NULL').run(
        new Date().toISOString(),
        email,
        purpose
      );
      const code = generateOtpCode();
      const salt = crypto.randomBytes(12).toString('hex');
      const now = new Date();
      const expiresAt = new Date(now.getTime() + 10 * 60_000).toISOString();
      db.prepare(
        `INSERT INTO otp_challenges (id, user_id, email, purpose, code_hash, salt, attempts, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`
      ).run(crypto.randomUUID(), user.id, email, purpose, hashOtpCode(code, salt), salt, expiresAt, now.toISOString());

      recordSimulatedEmail(
        email,
        purpose === 'password_reset' ? 'TriageX Password Reset Code' : 'Your TriageX Sign-In Code',
        'Use this 6-digit single-use code within 10 minutes. Never share it with anyone.',
        code
      );
    }

    // Identical anti-enumeration response
    return res.json({
      message: 'If an eligible account exists for this email, a 6-digit verification code has been sent.',
    });
  });

  router.post('/auth/otp/verify', (req, res) => {
    const ipHash = getClientIpHash(req);
    const parsed = otpVerifySchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid code.' });
    }
    const { email, code } = parsed.data;
    const rl = checkRateLimit(`otp_ver:${ipHash}:${email}`, 8, 10 * 60_000);
    if (!rl.allowed) return res.status(429).json({ error: 'Too many verification attempts.' });

    const challenge = db
      .prepare(
        `SELECT id, user_id, code_hash, salt, attempts, expires_at, consumed_at
         FROM otp_challenges WHERE email = ? AND purpose = 'login_otp' AND consumed_at IS NULL
         ORDER BY created_at DESC LIMIT 1`
      )
      .get(email) as
      | {
          id: string;
          user_id: string;
          code_hash: string;
          salt: string;
          attempts: number;
          expires_at: string;
          consumed_at: string | null;
        }
      | undefined;

    if (!challenge || new Date(challenge.expires_at).getTime() <= Date.now()) {
      return res.status(401).json({ error: 'That code has expired or is invalid. Request a fresh one.' });
    }
    if (challenge.attempts >= 5) {
      db.prepare('UPDATE otp_challenges SET consumed_at = ? WHERE id = ?').run(new Date().toISOString(), challenge.id);
      return res.status(429).json({ error: 'Maximum code attempts reached. Request a new code.' });
    }

    const candidateHash = hashOtpCode(code, challenge.salt);
    if (!constantTimeEqual(candidateHash, challenge.code_hash)) {
      db.prepare('UPDATE otp_challenges SET attempts = attempts + 1 WHERE id = ?').run(challenge.id);
      return res.status(401).json({ error: 'Invalid verification code.' });
    }

    db.prepare('UPDATE otp_challenges SET consumed_at = ? WHERE id = ?').run(new Date().toISOString(), challenge.id);
    const user = loadUserProfile(challenge.user_id);
    if (!user || !user.isActive) {
      return res.status(401).json({ error: 'Account unavailable.' });
    }

    const token = issueSessionForUser({ req, res, userId: user.id, mfaVerified: true, stepUpMinutes: 5 });
    db.prepare('INSERT INTO login_history (id, user_id, method, ip_hash, device_label, outcome, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)').run(
      crypto.randomUUID(),
      user.id,
      'email_otp',
      ipHash,
      'Browser',
      'success',
      new Date().toISOString()
    );
    appendAuditLog({
      actorId: user.id,
      actorType: 'user',
      action: 'sign_in_success',
      targetType: 'user',
      targetId: user.id,
      outcome: 'success',
      reason: 'Email one-time code sign-in.',
      ipHash,
    });

    return res.json({ token, user });
  });

  router.post('/auth/password-reset/confirm', (req, res) => {
    const ipHash = getClientIpHash(req);
    const email = String(req.body?.email ?? '').trim().toLowerCase();
    const code = String(req.body?.code ?? '').trim();
    const newPassword = String(req.body?.newPassword ?? '');

    if (!RX.email.test(email) || !/^\d{6}$/.test(code)) {
      return res.status(400).json({ error: 'Provide a valid email and 6-digit reset code.' });
    }
    const strengthErr = validatePasswordStrength(newPassword, email);
    if (strengthErr) return res.status(400).json({ error: strengthErr });

    const challenge = db
      .prepare(
        `SELECT id, user_id, code_hash, salt, attempts, expires_at
         FROM otp_challenges WHERE email = ? AND purpose = 'password_reset' AND consumed_at IS NULL
         ORDER BY created_at DESC LIMIT 1`
      )
      .get(email) as
      | { id: string; user_id: string; code_hash: string; salt: string; attempts: number; expires_at: string }
      | undefined;

    if (!challenge || new Date(challenge.expires_at).getTime() <= Date.now() || challenge.attempts >= 5) {
      return res.status(401).json({ error: 'Reset code is invalid or expired.' });
    }
    if (!constantTimeEqual(hashOtpCode(code, challenge.salt), challenge.code_hash)) {
      db.prepare('UPDATE otp_challenges SET attempts = attempts + 1 WHERE id = ?').run(challenge.id);
      return res.status(401).json({ error: 'Invalid reset code.' });
    }

    const now = new Date().toISOString();
    db.prepare('UPDATE otp_challenges SET consumed_at = ? WHERE id = ?').run(now, challenge.id);
    db.prepare('UPDATE users SET password_hash = ?, failed_login_attempts = 0, locked_until = NULL WHERE id = ?').run(
      hashPassword(newPassword),
      challenge.user_id
    );
    // Revoke all active sessions on password reset
    db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').run(now, challenge.user_id);
    flushDatabaseWal();
    void safeSyncUser(db, challenge.user_id);

    recordSimulatedEmail(
      email,
      'Your TriageX password was changed',
      'Your password was recently reset and all other sessions were signed out. If this was not you, contact your System Administrator immediately.'
    );
    appendAuditLog({
      actorId: challenge.user_id,
      actorType: 'user',
      action: 'password_reset_completed',
      targetType: 'user',
      targetId: challenge.user_id,
      outcome: 'success',
      ipHash,
    });

    return res.json({ message: 'Password updated and all other sessions signed out.' });
  });

  router.post('/auth/step-up', async (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;

    const parsed = stepUpSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Verification failed.' });
    }

    const stepUpRl = checkRateLimit(`stepup:${ctx.userId}:${getClientIpHash(req)}`, 5, 10 * 60_000);
    if (!stepUpRl.allowed) {
      return res.status(429).json({ error: 'Too many verification attempts. Please wait a few minutes and try again.' });
    }

    const userRow = db
      .prepare('SELECT password_hash, totp_secret, mfa_enabled, firebase_uid, email FROM users WHERE id = ?')
      .get(ctx.userId) as {
      password_hash: string | null;
      totp_secret: string | null;
      mfa_enabled: number;
      firebase_uid: string | null;
      email: string;
    };

    const totpGuard = new CimsServiceContainer(db).totpReplayGuard;
    let ok = false;
    if (parsed.data.totpCode && userRow.mfa_enabled === 1 && userRow.totp_secret) {
      ok = totpGuard.verifyAndConsume(ctx.userId, userRow.totp_secret, parsed.data.totpCode);
    } else if (parsed.data.password && userRow.password_hash) {
      ok = verifyPassword(parsed.data.password, userRow.password_hash);
    } else if (parsed.data.firebaseIdToken) {
      const adminApp = getFirebaseAdminApp();
      if (adminApp) {
        try {
          const decoded = await getFirebaseAdminAuth(adminApp).verifyIdToken(parsed.data.firebaseIdToken);
          const tokenEmail = String(decoded.email ?? '').trim().toLowerCase();
          if (
            decoded.email_verified === true &&
            ((userRow.firebase_uid && decoded.uid === userRow.firebase_uid) ||
              (!userRow.firebase_uid && tokenEmail === userRow.email.toLowerCase()))
          ) {
            ok = true;
            if (!userRow.firebase_uid) {
              db.prepare('UPDATE users SET firebase_uid = ? WHERE id = ?').run(decoded.uid, ctx.userId);
            }
          }
        } catch {
          ok = false;
        }
      }
    }

    if (!ok) {
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'step_up_failed',
        targetType: 'session',
        targetId: ctx.sessionId,
        outcome: 'failed',
        ipHash: getClientIpHash(req),
      });
      return res.status(401).json({ error: 'Verification failed. Please check your password or authenticator code and try again.' });
    }

    const stepUpUntil = new Date(Date.now() + 5 * 60_000).toISOString();
    db.prepare('UPDATE sessions SET step_up_until = ? WHERE id = ?').run(stepUpUntil, ctx.sessionId);
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'step_up_verified',
      targetType: 'session',
      targetId: ctx.sessionId,
      outcome: 'success',
      ipHash: getClientIpHash(req),
    });

    return res.json({ stepUpUntil });
  });

  router.post('/auth/logout', (req, res) => {
    const ctx = resolveSession(req);
    if (ctx) {
      db.prepare('UPDATE sessions SET revoked_at = ? WHERE id = ?').run(new Date().toISOString(), ctx.sessionId);
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'sign_out',
        targetType: 'session',
        targetId: ctx.sessionId,
        outcome: 'success',
        ipHash: getClientIpHash(req),
      });
    }
    res.clearCookie('cims_session', { path: '/' });
    return res.json({ ok: true });
  });

  router.get('/auth/me', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    return res.json({ user: ctx.user, stepUpUntil: ctx.stepUpUntil });
  });

  router.get('/auth/authorization', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const row = db
      .prepare('SELECT firebase_uid, mfa_enabled, is_verified_external, privacy_prefs FROM users WHERE id = ?')
      .get(ctx.userId) as {
      firebase_uid: string | null;
      mfa_enabled: number;
      is_verified_external: number;
      privacy_prefs: string;
    };
    const privacy = JSON.parse(row.privacy_prefs) as {
      hideEmailFromDirectory?: boolean;
    };
    const stepUpActive = Boolean(ctx.stepUpUntil && new Date(ctx.stepUpUntil).getTime() > Date.now());
    return res.json({
      userId: ctx.userId,
      firebaseLinked: Boolean(row.firebase_uid),
      authProvider: row.firebase_uid ? 'firebase_auth' : 'workspace_auth',
      roles: ctx.roles,
      permissions: getRoleCapabilitiesSummary(ctx.roles),
      mfaEnabled: row.mfa_enabled === 1,
      stepUpActive,
      stepUpUntil: ctx.stepUpUntil,
      isVerifiedExternal: row.is_verified_external === 1,
      privacyShieldActive: Boolean(privacy.hideEmailFromDirectory),
    });
  });

  // Native Firebase Authentication exchange (verifies Firebase ID token without sharing PII publicly)
  router.post('/auth/firebase', async (req, res) => {
    const ipHash = getClientIpHash(req);
    const rl = checkRateLimit(`fb_auth:${ipHash}`, 15, 10 * 60_000);
    if (!rl.allowed) {
      return res.status(429).json({ error: 'Too many authentication attempts. Please wait a moment.' });
    }

    const idToken = String(req.body?.idToken ?? '').trim();
    if (!idToken || idToken.length > 8192) {
      return res.status(400).json({ error: 'Google sign-in could not be verified. Please try again.' });
    }

    const verifier = options?.verifyFirebaseIdToken;
    const adminApp = verifier ? null : getFirebaseAdminApp();
    if (!verifier && !adminApp) {
      return res.status(503).json({ error: 'External sign-in is currently unavailable. Please use another sign-in method.' });
    }

    try {
      const decoded = verifier
        ? await verifier(idToken)
        : ((await getFirebaseAdminAuth(adminApp!).verifyIdToken(idToken)) as VerifiedFirebaseToken);
      const allowedProviders = new Set(['google.com', 'password', 'facebook.com']);
      const signInProvider = String(decoded.firebase?.sign_in_provider ?? '');
      if (!allowedProviders.has(signInProvider) || !decoded.uid) {
        return res.status(403).json({ error: 'This sign-in provider is not permitted.' });
      }

      const rawEmail = String(decoded.email ?? '').trim().toLowerCase();
      const verifiedEmail =
        rawEmail && decoded.email_verified === true && !isPlaceholderEmail(rawEmail) ? rawEmail : null;

      if (signInProvider === 'google.com' && !verifiedEmail) {
        return res.status(403).json({ error: 'A verified Google email address is required.' });
      }

      // Never match accounts by unverified email or placeholder @no-email.invalid addresses.
      const existing = verifiedEmail
        ? (db
            .prepare('SELECT id, is_active, firebase_uid, mfa_enabled FROM users WHERE firebase_uid = ? OR (email = ? AND email NOT LIKE ?)')
            .get(decoded.uid, verifiedEmail, '%@no-email.invalid') as
            | { id: string; is_active: number; firebase_uid: string | null; mfa_enabled: number }
            | undefined)
        : (db
            .prepare('SELECT id, is_active, firebase_uid, mfa_enabled FROM users WHERE firebase_uid = ?')
            .get(decoded.uid) as { id: string; is_active: number; firebase_uid: string | null; mfa_enabled: number } | undefined);

      let userId: string;
      const now = new Date().toISOString();

      if (existing) {
        if (existing.is_active === 0) {
          return res.status(403).json({ error: 'This workspace account has been deactivated.' });
        }
        if (existing.firebase_uid && existing.firebase_uid !== decoded.uid) {
          return res.status(409).json({
            error: 'This email is already linked to a different sign-in identity. Sign in with your existing method first.',
          });
        }
        userId = existing.id;
        if (!existing.firebase_uid) {
          db.prepare('UPDATE users SET firebase_uid = ?, email_verified = ? WHERE id = ?').run(
            decoded.uid,
            verifiedEmail ? 1 : 0,
            userId
          );
        }
      } else {
        userId = crypto.randomUUID();
        const safeName = String(decoded.name ?? '')
          .replace(/[^\p{L}\p{M} .'’-]/gu, '')
          .trim()
          .slice(0, 60) || 'Workspace Member';
        const displayName = safeName.split(' ')[0] || 'Member';
        const emailToStore = verifiedEmail ?? `${decoded.uid.replace(/[^a-zA-Z0-9_-]/g, '')}@no-email.invalid`;
        const defaultPrivacy = JSON.stringify({
          profileVisibility: 'team',
          hideEmailFromDirectory: true,
          hideOnlineStatus: true,
          readReceipts: true,
          chatRetentionDays: 30,
          appLockMinutes: 15,
        });

        db.prepare(
          `INSERT INTO users (
             id, firebase_uid, email, password_hash, full_name, display_name,
             department, job_title, avatar_url, privacy_prefs, is_active, email_verified,
             is_verified_external, created_at
           ) VALUES (?, ?, ?, NULL, ?, ?, 'Operations', 'Authenticated Member', NULL, ?, 1, ?, 0, ?)`
        ).run(
          userId,
          decoded.uid,
          emailToStore,
          safeName,
          displayName,
          defaultPrivacy,
          verifiedEmail ? 1 : 0,
          now
        );

        db.prepare('INSERT INTO user_roles (user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?)').run(
          userId,
          'employee',
          userId,
          now
        );

        appendAuditLog({
          actorId: userId,
          actorType: 'user',
          action: 'user_registered_firebase',
          targetType: 'user',
          targetId: userId,
          outcome: 'success',
          reason: `Provisioned standard employee access via ${signInProvider}.`,
          ipHash,
        });
      }

      // Never skip two-step verification on Firebase/social sign-in when the account has MFA enabled.
      if (existing?.mfa_enabled === 1) {
        const pendingToken = generateSessionToken();
        db.prepare(
          `INSERT INTO sessions (id, token_hash, user_id, ip_hash, user_agent, device_label, mfa_verified, last_active_at, expires_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`
        ).run(
          crypto.randomUUID(),
          sha256Hex(pendingToken),
          userId,
          ipHash,
          String(req.headers['user-agent'] ?? 'Browser').slice(0, 120),
          'MFA Pending Session',
          now,
          new Date(Date.now() + 10 * 60_000).toISOString(),
          now
        );
        appendAuditLog({
          actorId: userId,
          actorType: 'user',
          action: 'sign_in_mfa_challenge',
          targetType: 'user',
          targetId: userId,
          outcome: 'success',
          reason: `Second factor required after ${signInProvider} sign-in.`,
          ipHash,
        });
        return res.json({ requiresMfa: true, mfaTicket: pendingToken });
      }

      const token = issueSessionForUser({ req, res, userId, mfaVerified: true, stepUpMinutes: 5 });
      const loginMethod =
        signInProvider === 'facebook.com'
          ? 'firebase_facebook'
          : 'firebase_google';
      db.prepare('INSERT INTO login_history (id, user_id, method, ip_hash, device_label, outcome, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)').run(
        crypto.randomUUID(),
        userId,
        loginMethod,
        ipHash,
        'Browser',
        'success',
        now
      );
      appendAuditLog({
        actorId: userId,
        actorType: 'user',
        action: 'sign_in_success',
        targetType: 'user',
        targetId: userId,
        outcome: 'success',
        reason: `Verified sign-in (${signInProvider}).`,
        ipHash,
      });

      return res.json({ token, user: loadUserProfile(userId) });
    } catch {
      appendAuditLog({
        actorId: null,
        actorType: 'user',
        action: 'firebase_sign_in_failed',
        targetType: 'auth',
        targetId: 'firebase',
        outcome: 'failed',
        reason: 'Invalid or expired Firebase ID token.',
        ipHash,
      });
      return res.status(401).json({ error: 'Firebase authentication token could not be verified.' });
    }
  });

  // Safe authenticated provider linking (user must be signed in to existing account first)
  router.post('/auth/link-provider', async (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const idToken = String(req.body?.idToken ?? '').trim();
    if (!idToken || idToken.length > 8192) {
      return res.status(400).json({ error: 'Verification token is missing or invalid.' });
    }
    const adminApp = getFirebaseAdminApp();
    if (!adminApp) {
      return res.status(503).json({ error: 'External sign-in linking is currently unavailable.' });
    }
    try {
      const decoded = await getFirebaseAdminAuth(adminApp).verifyIdToken(idToken);
      const allowedProviders = new Set(['google.com', 'facebook.com']);
      const signInProvider = String(decoded.firebase?.sign_in_provider ?? '');
      if (!allowedProviders.has(signInProvider) || !decoded.uid) {
        return res.status(403).json({ error: 'This sign-in provider cannot be linked.' });
      }
      const inUse = db
        .prepare('SELECT id FROM users WHERE firebase_uid = ? AND id != ?')
        .get(decoded.uid, ctx.userId) as { id: string } | undefined;
      if (inUse) {
        return res.status(409).json({ error: 'This sign-in identity is already linked to another account.' });
      }
      db.prepare('UPDATE users SET firebase_uid = ? WHERE id = ?').run(decoded.uid, ctx.userId);
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'auth_provider_linked',
        targetType: 'user',
        targetId: ctx.userId,
        outcome: 'success',
        reason: `Linked ${signInProvider} identity while signed in.`,
        ipHash: getClientIpHash(req),
      });
      return res.json({ user: loadUserProfile(ctx.userId), linkedProvider: signInProvider });
    } catch {
      return res.status(401).json({ error: 'External sign-in token could not be verified.' });
    }
  });

  // Admin-only email delivery status (never exposes message bodies, OTP codes, or tokens)
  router.get('/admin/outbox/status', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('system_admin') && !ctx.roles.includes('it_admin')) {
      return res.status(403).json({ error: 'Administrator access required.' });
    }
    return res.json({
      smtp: defaultEmailOutbox.getStartupStatus(),
      items: defaultEmailOutbox.listStatusSummary(30),
    });
  });

  // Demo workspace outbox & synthetic role directory — disabled in production and off by default everywhere.
  router.get('/demo/outbox', (_req, res) => {
    if (!isDemoOutboxEnabled()) {
      return res.status(404).json({ error: 'Not found.' });
    }
    const adminRow = db
      .prepare('SELECT password_hash FROM users WHERE id = ?')
      .get('11111111-1111-4111-8111-111111111101') as { password_hash: string | null } | undefined;
    if (!adminRow?.password_hash) {
      return res.json({ claimed: false, emails: [], demoPersonas: [] });
    }
    const emails = db
      .prepare('SELECT id, to_email, subject, body_preview, otp_demo_hint, created_at FROM simulated_emails ORDER BY created_at DESC LIMIT 12')
      .all();
    const personas = db
      .prepare(
        `SELECT u.id, u.email, u.full_name, u.job_title, u.is_verified_external, GROUP_CONCAT(ur.role) as roles_csv
         FROM users u JOIN user_roles ur ON u.id = ur.user_id
         WHERE u.email LIKE '%@indusgrid-demo.example' OR u.email LIKE '%@vendor-partner.example'
         GROUP BY u.id ORDER BY u.id ASC`
      )
      .all() as Array<{ id: string; email: string; full_name: string; job_title: string; is_verified_external: number; roles_csv: string }>;

    return res.json({
      claimed: true,
      emails,
      demoPersonas: personas.map((p) => ({
        email: p.email,
        fullName: p.full_name,
        jobTitle: p.job_title,
        roles: p.roles_csv.split(','),
      })),
    });
  });

  // 2. Profile, MFA & Privacy Center
  router.get('/auth/sessions', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const rows = db
      .prepare(
        `SELECT id, device_label, user_agent, last_active_at, created_at, expires_at
         FROM sessions WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY last_active_at DESC`
      )
      .all(ctx.userId, new Date().toISOString()) as Array<Record<string, unknown>>;
    return res.json({
      sessions: rows.map((r) => ({ ...r, isCurrent: r.id === ctx.sessionId })),
    });
  });

  router.delete('/auth/sessions/:id', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(400).json({ error: 'Invalid session ID.' });
    const result = db.prepare('UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ?').run(
      new Date().toISOString(),
      req.params.id,
      ctx.userId
    );
    if (Number(result.changes) === 0) {
      return res.status(404).json({ error: 'Session not found.' });
    }
    return res.json({ ok: true });
  });

  router.post('/auth/sessions/revoke-all', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL').run(
      new Date().toISOString(),
      ctx.userId,
      ctx.sessionId
    );
    return res.json({ ok: true });
  });

  router.get('/auth/login-history', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const rows = db
      .prepare('SELECT id, method, ip_hash, device_label, outcome, created_at FROM login_history WHERE user_id = ? ORDER BY created_at DESC LIMIT 25')
      .all(ctx.userId);
    return res.json({ history: rows });
  });

  router.post('/auth/mfa/setup', async (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const currentRow = db
      .prepare('SELECT mfa_enabled FROM users WHERE id = ?')
      .get(ctx.userId) as { mfa_enabled: number } | undefined;
    if (currentRow?.mfa_enabled === 1 && !requireStepUp(ctx, res)) return;
    const secret = generateTotpSecret();
    db.prepare('UPDATE users SET totp_secret = ? WHERE id = ?').run(secret, ctx.userId);
    const otpAuthUri = buildOtpAuthUri(ctx.user.email, secret);
    const qrDataUrl = await QRCode.toDataURL(otpAuthUri, { width: 200, margin: 1 });
    return res.json({ secret, qrDataUrl });
  });

  router.post('/auth/mfa/cancel', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const currentRow = db
      .prepare('SELECT mfa_enabled FROM users WHERE id = ?')
      .get(ctx.userId) as { mfa_enabled: number } | undefined;
    if (currentRow?.mfa_enabled === 0) {
      db.prepare('UPDATE users SET totp_secret = NULL WHERE id = ?').run(ctx.userId);
    }
    return res.json({ ok: true });
  });

  router.post('/auth/mfa/enable', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const code = String(req.body?.code ?? '').trim();
    const userRow = db
      .prepare('SELECT totp_secret, mfa_enabled FROM users WHERE id = ?')
      .get(ctx.userId) as { totp_secret: string | null; mfa_enabled: number };
    if (userRow?.mfa_enabled === 1 && !requireStepUp(ctx, res)) return;
    const rl = checkRateLimit(`mfa_enable:${ctx.userId}:${getClientIpHash(req)}`, 8, 10 * 60_000);
    if (!rl.allowed) {
      return res.status(429).json({ error: 'Too many verification attempts. Please wait a few minutes and try again.' });
    }
    const totpGuard = new CimsServiceContainer(db).totpReplayGuard;
    if (!userRow?.totp_secret || !totpGuard.verifyAndConsume(ctx.userId, userRow.totp_secret, code)) {
      return res.status(400).json({ error: 'Authenticator code did not match. Check the 6-digit code and try again.' });
    }
    const recoveryCodes = generateRecoveryCodes(10);
    const now = new Date().toISOString();
    db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(ctx.userId);
    const ins = db.prepare('INSERT INTO recovery_codes (id, user_id, code_hash, created_at) VALUES (?, ?, ?, ?)');
    for (const rc of recoveryCodes) {
      ins.run(crypto.randomUUID(), ctx.userId, sha256Hex(rc), now);
    }
    db.prepare('UPDATE users SET mfa_enabled = 1 WHERE id = ?').run(ctx.userId);
    flushDatabaseWal();
    void safeSyncUser(db, ctx.userId);
    recordSimulatedEmail(ctx.user.email, 'Two-step verification enabled', 'Authenticator two-step verification is now active on your account.');
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'mfa_enabled',
      targetType: 'user',
      targetId: ctx.userId,
      outcome: 'success',
      ipHash: getClientIpHash(req),
    });
    return res.json({ recoveryCodes, user: loadUserProfile(ctx.userId) });
  });

  // Read-only quick test to confirm a Google Authenticator 6-digit code matches the enrolled secret.
  // Never grants a session or step-up elevation and never logs the code or secret.
  router.post('/auth/mfa/test', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const ipHash = getClientIpHash(req);
    const rl = checkRateLimit(`mfa_test:${ctx.userId}:${ipHash}`, 10, 10 * 60_000);
    if (!rl.allowed) {
      return res.status(429).json({
        valid: false,
        error: 'Too many test attempts. Please wait a few minutes before trying again.',
      });
    }
    const rawCode = typeof req.body?.code === 'string' ? req.body.code.trim() : '';
    if (!/^\d{6}$/.test(rawCode)) {
      return res.status(400).json({
        valid: false,
        error: 'Enter a 6-digit numeric code from Google Authenticator.',
      });
    }
    const userRow = db
      .prepare('SELECT totp_secret, mfa_enabled FROM users WHERE id = ?')
      .get(ctx.userId) as { totp_secret: string | null; mfa_enabled: number } | undefined;
    if (!userRow || userRow.mfa_enabled !== 1 || !userRow.totp_secret) {
      return res.status(400).json({
        valid: false,
        error: 'Two-step verification is not enrolled on this account yet.',
      });
    }
    const ok = verifyTotpCode(userRow.totp_secret, rawCode);
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'mfa_quick_test',
      targetType: 'user',
      targetId: ctx.userId,
      outcome: ok ? 'success' : 'failed',
      reason: 'User ran authenticator quick-test check (no elevation granted).',
      ipHash,
    });
    if (!ok) {
      return res.status(400).json({
        valid: false,
        error: 'Code did not match. Wait for a fresh code and confirm your phone clock is set to automatic time.',
      });
    }
    return res.json({
      valid: true,
      checkedAt: new Date().toISOString(),
      message: 'Verified — this code matches your Google Authenticator setup.',
    });
  });

  router.post('/auth/mfa/disable', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!requireStepUp(ctx, res)) return;
    const privileged: RoleName[] = [
      'system_admin',
      'security_manager',
      'it_admin',
      'security_analyst',
      'incident_response',
      'auditor',
      'executive',
    ];
    if (ctx.roles.some((r) => privileged.includes(r))) {
      return res.status(403).json({ error: 'Two-step verification cannot be disabled for privileged operational roles.' });
    }
    db.prepare('UPDATE users SET mfa_enabled = 0, totp_secret = NULL WHERE id = ?').run(ctx.userId);
    flushDatabaseWal();
    void safeSyncUser(db, ctx.userId);
    db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(ctx.userId);
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'mfa_disabled',
      targetType: 'user',
      targetId: ctx.userId,
      outcome: 'success',
      ipHash: getClientIpHash(req),
    });
    return res.json({ user: loadUserProfile(ctx.userId) });
  });

  router.patch('/profile', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const parsed = updateProfileSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid profile update.' });
    }
    const d = parsed.data;
    db.prepare(
      `UPDATE users SET
        full_name = COALESCE(?, full_name),
        display_name = COALESCE(?, display_name),
        department = COALESCE(?, department),
        job_title = COALESCE(?, job_title),
        theme_pref = COALESCE(?, theme_pref),
        notification_pref = COALESCE(?, notification_pref)
       WHERE id = ?`
    ).run(
      d.fullName ?? null,
      d.displayName ?? null,
      d.department ?? null,
      d.jobTitle ?? null,
      d.themePref ?? null,
      d.notificationPref ? JSON.stringify(d.notificationPref) : null,
      ctx.userId
    );
    return res.json({ user: loadUserProfile(ctx.userId) });
  });

  router.patch('/profile/privacy', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const parsed = updatePrivacySchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid privacy settings.' });
    }
    db.prepare('UPDATE users SET privacy_prefs = ? WHERE id = ?').run(JSON.stringify(parsed.data), ctx.userId);
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'privacy_preferences_updated',
      targetType: 'user',
      targetId: ctx.userId,
      outcome: 'success',
      ipHash: getClientIpHash(req),
    });
    return res.json({ user: loadUserProfile(ctx.userId) });
  });

  router.post('/profile/change-password', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const currentPassword = String(req.body?.currentPassword ?? '');
    const newPassword = String(req.body?.newPassword ?? '');
    const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(ctx.userId) as { password_hash: string | null };
    if (row.password_hash && !verifyPassword(currentPassword, row.password_hash)) {
      return res.status(401).json({ error: 'Current password is incorrect.' });
    }
    const err = validatePasswordStrength(newPassword, ctx.user.email, { mfaEnabled: ctx.user.mfaEnabled });
    if (err) return res.status(400).json({ error: err });

    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(newPassword), ctx.userId);
    db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL').run(
      new Date().toISOString(),
      ctx.userId,
      ctx.sessionId
    );
    flushDatabaseWal();
    void safeSyncUser(db, ctx.userId);
    recordSimulatedEmail(ctx.user.email, 'Password changed', 'Your TriageX password was changed and other sessions were signed out.');
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'password_changed',
      targetType: 'user',
      targetId: ctx.userId,
      outcome: 'success',
      ipHash: getClientIpHash(req),
    });
    return res.json({ message: 'Password updated successfully.', user: loadUserProfile(ctx.userId) });
  });

  // 3. Incidents & Lifecycle
  router.get('/incidents', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;

    // Pure System Admin (without IT Admin / Security roles) sees ZERO incident records (BR-24, FR-26)
    const canSeeAnyIncident =
      hasPermission(ctx.roles, 'incidents_read_all') ||
      hasPermission(ctx.roles, 'incidents_read_assigned') ||
      hasPermission(ctx.roles, 'incidents_read_own') ||
      hasPermission(ctx.roles, 'incidents_read_action_summary');

    if (!canSeeAnyIncident) {
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'incident_list_denied',
        targetType: 'incident',
        targetId: '*',
        outcome: 'denied',
        reason: 'Role is prohibited from reading incident content.',
        ipHash: getClientIpHash(req),
      });
      return res.status(403).json({ error: 'Your role does not have access to incident records.' });
    }

    // Unverified external reporter sees nothing (FR-16, BR-02)
    if (
      ctx.roles.length === 1 &&
      ctx.roles[0] === 'external_reporter' &&
      !ctx.user.isVerifiedExternal
    ) {
      return res.json({ incidents: [], pendingExternalVerification: true });
    }

    const q = String(req.query.q ?? '').trim().toLowerCase();
    const statusFilter = String(req.query.status ?? '').trim();
    const severityFilter = String(req.query.severity ?? '').trim();
    const categoryFilter = String(req.query.category ?? '').trim();
    const sourceFilter = String(req.query.sourceType ?? '').trim();
    const overdueOnly = req.query.overdueOnly === 'true';

    const rows = db
      .prepare(
        `SELECT i.*, rep.full_name as reporter_name, rep.email as reporter_email,
                own.full_name as owner_name, dup.display_id as dup_display_id
         FROM incidents i
         JOIN users rep ON i.reporter_id = rep.id
         LEFT JOIN users own ON i.owner_id = own.id
         LEFT JOIN incidents dup ON i.duplicate_of = dup.id
         ORDER BY i.created_at DESC`
      )
      .all() as Array<Record<string, unknown>>;

    const pageRaw = Number(req.query.page ?? 1);
    const pageSizeRaw = Number(req.query.pageSize ?? 50);
    const page = Number.isFinite(pageRaw) && pageRaw >= 1 ? Math.floor(pageRaw) : 1;
    const pageSize = Number.isFinite(pageSizeRaw) && pageSizeRaw >= 1 ? Math.min(200, Math.floor(pageSizeRaw)) : 50;

    const isReporterOnlyList =
      (ctx.roles.includes('employee') || ctx.roles.includes('external_reporter')) &&
      !ctx.roles.some((r) => ['security_analyst', 'incident_response', 'security_manager', 'auditor', 'it_admin', 'executive'].includes(r));

    const effectiveSeverityFilter = isReporterOnlyList ? '' : severityFilter;
    const effectiveSourceFilter = isReporterOnlyList ? '' : sourceFilter;
    const effectiveOverdueOnly = isReporterOnlyList ? false : overdueOnly;

    // Fast path: filter access rules BEFORE paging & computing expensive fields
    const accessFiltered = rows.filter((r) => canUserAccessIncident(ctx, r)).filter((r) => {
      if (q) {
        const hay = `${String(r.display_id ?? '')} ${String(r.title ?? '')} ${String(r.affected_asset ?? '')} ${String(r.category ?? '')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      if (statusFilter && String(r.status) !== statusFilter) return false;
      if (effectiveSeverityFilter && String(r.severity ?? '') !== effectiveSeverityFilter) return false;
      if (categoryFilter && String(r.category) !== categoryFilter) return false;
      if (effectiveSourceFilter && String(r.source_type) !== effectiveSourceFilter) return false;
      if (effectiveOverdueOnly) {
        const st = String(r.status);
        const due = new Date(String(r.triage_due_at)).getTime();
        if (!((st === 'reported' || st === 'triage') && due < Date.now())) return false;
      }
      return true;
    });

    const total = accessFiltered.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const safePage = Math.min(page, totalPages);
    const start = (safePage - 1) * pageSize;
    const pageItems = accessFiltered.slice(start, start + pageSize).map((r) => {
      const row = buildIncidentSummaryRow(r, ctx);
      if (!isReporterOnlyList) return row;
      return {
        ...row,
        severity: null,
        ownerId: null,
        ownerName: null,
        ownerTeam: null,
        triageOverdue: false,
        involvesRegulatedData: false,
        legalImpact: false,
      };
    });

    return res.json({
      incidents: pageItems,
      page: safePage,
      pageSize,
      total,
      totalPages,
    });
  });

  router.post('/incidents', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (getPolicyValue<boolean>('maintenance_read_only', false)) {
      return res.status(503).json({ error: 'System is currently in read-only maintenance mode.' });
    }
    if (!hasPermission(ctx.roles, 'incidents_create')) {
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'incident_create_denied',
        targetType: 'incident',
        targetId: '*',
        outcome: 'denied',
        ipHash: getClientIpHash(req),
      });
      return res.status(403).json({ error: 'Your role cannot submit incident reports.' });
    }
    if (ctx.roles.includes('external_reporter') && !ctx.roles.includes('employee') && !ctx.user.isVerifiedExternal) {
      return res.status(403).json({ error: 'External reporter account is pending System Administrator verification.' });
    }

    const parsed = createIncidentSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid report fields.' });
    }
    const d = parsed.data;
    const discoveryMs = new Date(d.discoveryTime).getTime();
    if (Number.isNaN(discoveryMs) || discoveryMs > Date.now() + 60_000) {
      return res.status(400).json({ error: 'Discovery time must be a valid date/time not in the future.' });
    }

    const idempotencyKey = d.idempotencyKey || `idem-${ctx.userId}-${sha256Hex(d.title + d.affectedAsset + d.discoveryTime).slice(0, 16)}`;
    const existingIdem = db.prepare('SELECT id, display_id FROM incidents WHERE idempotency_key = ?').get(idempotencyKey) as
      | { id: string; display_id: string }
      | undefined;
    if (existingIdem) {
      return res.status(200).json({ id: existingIdem.id, displayId: existingIdem.display_id, deduplicated: true });
    }

    const incId = crypto.randomUUID();
    const displayId = nextIncidentDisplayId();
    const now = new Date().toISOString();
    const highMin = getPolicyValue<number>('triage_target_high_min', 60);
    const otherMin = getPolicyValue<number>('triage_target_other_min', 240);
    const triageDueAt = computeTriageDueAt(d.suggestedSeverity ?? null, highMin, otherMin);

    db.prepare(
      `INSERT INTO incidents (
        id, display_id, title, description, category, severity, suggested_severity, status,
        affected_asset, discovery_time, contact_info, source_type, reporter_id, is_confidential,
        triage_due_at, involves_regulated_data, legal_impact, idempotency_key, row_version, created_at
      ) VALUES (?, ?, ?, ?, ?, NULL, ?, 'reported', ?, ?, ?, 'user', ?, ?, ?, ?, ?, ?, 1, ?)`
    ).run(
      incId,
      displayId,
      d.title,
      d.description,
      d.category,
      d.suggestedSeverity ?? null,
      d.affectedAsset,
      new Date(discoveryMs).toISOString(),
      d.contactInfo ?? ctx.user.email,
      ctx.userId,
      d.isConfidential ? 1 : 0,
      triageDueAt,
      d.involvesRegulatedData ? 1 : 0,
      d.legalImpact ? 1 : 0,
      idempotencyKey,
      now
    );

    db.prepare(
      'INSERT INTO incident_status_history (id, incident_id, from_status, to_status, actor_id, reason, at) VALUES (?, ?, NULL, ?, ?, ?, ?)'
    ).run(crypto.randomUUID(), incId, 'reported', ctx.userId, 'Incident report submitted.', now);

    // Notify analysts & CISO if high/critical suggested or regulated data
    const analysts = db.prepare("SELECT user_id FROM user_roles WHERE role = 'security_analyst'").all() as Array<{ user_id: string }>;
    for (const a of analysts) {
      createNotification({
        incidentId: incId,
        recipientId: a.user_id,
        event: 'incident_reported',
        message: `New report ${displayId} queued for triage.`,
      });
    }
    if (d.suggestedSeverity === 'critical' || d.suggestedSeverity === 'high' || d.involvesRegulatedData || d.legalImpact) {
      const managers = db.prepare("SELECT user_id FROM user_roles WHERE role = 'security_manager'").all() as Array<{ user_id: string }>;
      for (const m of managers) {
        createNotification({
          incidentId: incId,
          recipientId: m.user_id,
          event: 'priority_intake_alert',
          message: `Priority report ${displayId} flagged for immediate review.`,
        });
      }
    }
    createNotification({
      incidentId: incId,
      recipientId: ctx.userId,
      event: 'report_confirmed',
      message: `Your incident report ${displayId} has been received.`,
    });

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'incident_created',
      targetType: 'incident',
      targetId: incId,
      outcome: 'success',
      reason: `Created ${displayId}.`,
      ipHash: getClientIpHash(req),
    });

    defaultRealtimeHub.broadcastThreatUpdate({
      reason: 'incident_created',
      displayId,
      status: 'reported',
      severity: d.suggestedSeverity ?? null,
    });

    return res.status(201).json({ id: incId, displayId });
  });

  function loadScopedIncidentDetail(
    ctx: AuthSessionContext,
    incidentId: string,
    req: Request
  ): { incident: IncidentDetail; safeReporterView: boolean } | null {
    if (!RX.uuid.test(incidentId)) {
      return null;
    }

    const raw = db
      .prepare(
        `SELECT i.*, rep.full_name as reporter_name, rep.email as reporter_email,
                own.full_name as owner_name, dup.display_id as dup_display_id
         FROM incidents i
         JOIN users rep ON i.reporter_id = rep.id
         LEFT JOIN users own ON i.owner_id = own.id
         LEFT JOIN incidents dup ON i.duplicate_of = dup.id
         WHERE i.id = ?`
      )
      .get(incidentId) as Record<string, unknown> | undefined;

    if (!raw || !canUserAccessIncident(ctx, raw)) {
      if (raw) {
        appendAuditLog({
          actorId: ctx.userId,
          actorType: 'user',
          action: 'incident_read_denied',
          targetType: 'incident',
          targetId: incidentId,
          outcome: 'denied',
          ipHash: getClientIpHash(req),
        });
      }
      return null;
    }

    const summary = buildIncidentSummaryRow(raw, ctx);
    const isReporterSafeView =
      (ctx.roles.includes('employee') || ctx.roles.includes('external_reporter')) &&
      !ctx.roles.some((r) => ['security_analyst', 'incident_response', 'security_manager', 'auditor', 'it_admin'].includes(r));

    const statusHistory = db
      .prepare(
        `SELECT h.id, h.from_status as fromStatus, h.to_status as toStatus, u.full_name as actorName, h.reason, h.at
         FROM incident_status_history h JOIN users u ON h.actor_id = u.id
         WHERE h.incident_id = ? ORDER BY h.at ASC`
      )
      .all(incidentId) as IncidentDetail['statusHistory'];

    if (isReporterSafeView) {
      // Safe view for Employees / External Reporters (FR-16): NO internal notes, NO restricted evidence, NO assignee personal name
      const safeOwnEvidence = db
        .prepare(
          `SELECT e.id, e.original_name as originalName, e.mime, e.size_bytes as sizeBytes, e.sha256,
                  u.full_name as uploaderName, e.uploaded_at as uploadedAt, e.restricted
           FROM evidence e JOIN users u ON e.uploader_id = u.id
           WHERE e.incident_id = ? AND e.restricted = 0 AND e.uploader_id = ?`
        )
        .all(incidentId, ctx.userId) as unknown as IncidentDetail['evidence'];

      const safeSummary: IncidentDetail = {
        ...summary,
        severity: null,
        ownerId: null,
        ownerName: null,
        ownerTeam: null,
        triageOverdue: false,
        involvesRegulatedData: false,
        legalImpact: false,
        contactInfo: null,
        sourceTimestamp: null,
        statusHistory: statusHistory.map((h) => ({
          ...h,
          actorName: 'TriageX',
          reason: '',
        })),
        assignments: [],
        notes: [],
        actions: [],
        recoveryResults: [],
        evidence: safeOwnEvidence,
        evidenceAccessLogs: [],
        closures: [],
        reopens: [],
        postIncidentReview: null,
        legalDecision: null,
        sharingApprovals: [],
        escalations: [],
        threatLookups: [],
      };
      return { incident: safeSummary, safeReporterView: true };
    }

    const assignments = db
      .prepare(
        `SELECT a.id, own.full_name as assigneeName, a.assignee_team as assigneeTeam,
                byu.full_name as assignedByName, a.reason, a.at
         FROM incident_assignments a
         LEFT JOIN users own ON a.assignee_user_id = own.id
         JOIN users byu ON a.assigned_by = byu.id
         WHERE a.incident_id = ? ORDER BY a.at ASC`
      )
      .all(incidentId) as IncidentDetail['assignments'];

    const notes = db
      .prepare(
        `SELECT n.id, u.full_name as authorName, n.kind, n.body, n.corrects_id as correctsId, n.at
         FROM incident_notes n JOIN users u ON n.author_id = u.id
         WHERE n.incident_id = ? ORDER BY n.at ASC`
      )
      .all(incidentId) as IncidentDetail['notes'];

    const actions = db
      .prepare(
        `SELECT ra.id, ra.type, ra.description, ra.affects_live_system as affectsLiveSystem,
                ra.requested_by as requestedById, reqU.full_name as requestedByName,
                ra.approval_status as approvalStatus, appU.full_name as approvedByName,
                ra.approved_at as approvedAt, ra.outcome, ra.simulated, ra.created_at as createdAt
         FROM response_actions ra
         JOIN users reqU ON ra.requested_by = reqU.id
         LEFT JOIN users appU ON ra.approved_by = appU.id
         WHERE ra.incident_id = ? ORDER BY ra.created_at ASC`
      )
      .all(incidentId)
      .map((r: Record<string, unknown>) => ({
        ...r,
        affectsLiveSystem: Number(r.affectsLiveSystem) === 1,
        simulated: Number(r.simulated) === 1,
      })) as IncidentDetail['actions'];

    const recoveryResults = db
      .prepare(
        `SELECT rr.id, rr.source, rr.status, rr.system_name as systemName, u.full_name as enteredByName, rr.notes, rr.created_at as createdAt
         FROM recovery_results rr JOIN users u ON rr.entered_by = u.id
         WHERE rr.incident_id = ? ORDER BY rr.created_at ASC`
      )
      .all(incidentId) as IncidentDetail['recoveryResults'];

    const evidenceAccessLevel = getCaseEvidenceAccessLevel(
      db,
      { userId: ctx.userId, roles: ctx.roles, isVerifiedExternal: ctx.user.isVerifiedExternal },
      { id: incidentId, ownerId: summary.ownerId, reporterId: summary.reporterId }
    );
    const canManageAccess = canManageEvidenceAccess(
      { userId: ctx.userId, roles: ctx.roles },
      { ownerId: summary.ownerId }
    );

    const evidence =
      evidenceAccessLevel === 'none'
        ? []
        : (db
            .prepare(
              `SELECT e.id, e.original_name as originalName, e.mime, e.size_bytes as sizeBytes, e.sha256,
                      u.full_name as uploaderName, e.uploaded_at as uploadedAt, e.restricted
               FROM evidence e JOIN users u ON e.uploader_id = u.id
               WHERE e.incident_id = ? ORDER BY e.uploaded_at ASC`
            )
            .all(incidentId)
            .map((e: Record<string, unknown>) => ({
              ...e,
              restricted: Number(e.restricted) === 1,
            })) as IncidentDetail['evidence']);

    const evidenceAccessLogs =
      evidenceAccessLevel === 'none'
        ? []
        : (db
            .prepare(
              `SELECT l.id, l.evidence_id as evidenceId, e.original_name as originalName, u.full_name as userName,
                      l.action, l.hash_verified as hashVerified, l.at
               FROM evidence_access_log l
               JOIN evidence e ON l.evidence_id = e.id
               JOIN users u ON l.user_id = u.id
               WHERE e.incident_id = ? ORDER BY l.at DESC`
            )
            .all(incidentId)
            .map((l: Record<string, unknown>) => ({ ...l, hashVerified: Number(l.hashVerified) === 1 })) as IncidentDetail['evidenceAccessLogs']);

    const closures = db
      .prepare(
        `SELECT c.id, c.summary, c.root_cause as rootCause, c.verification_result as verificationResult,
                u.full_name as closedByName, c.closed_at as closedAt
         FROM closures c JOIN users u ON c.closed_by = u.id
         WHERE c.incident_id = ? ORDER BY c.closed_at ASC`
      )
      .all(incidentId) as IncidentDetail['closures'];

    const reopens = db
      .prepare(
        `SELECT r.id, r.reason, u.full_name as reopenedByName, r.reopened_at as reopenedAt
         FROM reopens r JOIN users u ON r.reopened_by = u.id
         WHERE r.incident_id = ? ORDER BY r.reopened_at ASC`
      )
      .all(incidentId) as IncidentDetail['reopens'];

    const reviewRow = db
      .prepare(
        `SELECT p.id, p.due_at as dueAt, p.completed_at as completedAt, p.body, u.full_name as authorName
         FROM post_incident_reviews p LEFT JOIN users u ON p.author_id = u.id
         WHERE p.incident_id = ?`
      )
      .get(incidentId) as
      | { id: string; dueAt: string; completedAt: string | null; body: string | null; authorName: string | null }
      | undefined;

    const legalRow = db
      .prepare(
        `SELECT l.id, l.notification_needed as notificationNeeded, u.full_name as decidedByName, l.decided_at as decidedAt, l.note
         FROM legal_notification_decisions l JOIN users u ON l.decided_by = u.id
         WHERE l.incident_id = ?`
      )
      .get(incidentId) as
      | { id: string; notificationNeeded: number; decidedByName: string; decidedAt: string; note: string }
      | undefined;

    const sharingApprovals = db
      .prepare(
        `SELECT s.id, u.full_name as approvedByName, s.sharing_level as sharingLevel, s.recipient_label as recipientLabel, s.created_at as createdAt
         FROM sharing_approvals s JOIN users u ON s.approved_by = u.id
         WHERE s.incident_id = ? ORDER BY s.created_at DESC`
      )
      .all(incidentId) as IncidentDetail['sharingApprovals'];

    const escalations = db
      .prepare(
        `SELECT e.id, e.level, e.due_at as dueAt, e.acknowledged_at as acknowledgedAt,
                u.full_name as acknowledgedByName, e.escalated_at as escalatedAt
         FROM escalations e LEFT JOIN users u ON e.acknowledged_by = u.id
         WHERE e.incident_id = ? ORDER BY e.due_at ASC`
      )
      .all(incidentId) as IncidentDetail['escalations'];

    const threatLookups = db
      .prepare(
        `SELECT id, indicator, indicator_type as indicatorType, reputation, category, source, retrieved_at as retrievedAt
         FROM threat_lookups WHERE incident_id = ? ORDER BY retrieved_at DESC`
      )
      .all(incidentId) as IncidentDetail['threatLookups'];

    const evidenceAccessGrants = canManageAccess
      ? (db
          .prepare(
            `SELECT g.id, g.user_id as userId, u.full_name as userName, u.email as userEmail,
                    g.permission, g.reason, gu.full_name as grantedByName, g.granted_at as grantedAt,
                    g.revoked_at as revokedAt, ru.full_name as revokedByName, g.revoke_reason as revokeReason
             FROM case_evidence_access g
             JOIN users u ON u.id = g.user_id
             JOIN users gu ON gu.id = g.granted_by
             LEFT JOIN users ru ON ru.id = g.revoked_by
             WHERE g.incident_id = ?
             ORDER BY g.granted_at DESC`
          )
          .all(incidentId) as IncidentDetail['evidenceAccessGrants'])
      : undefined;

    const collaboratorsRaw = db
      .prepare(
        `SELECT c.user_id as userId, u.full_name as userName, u.email as userEmail,
                ab.full_name as addedByName, c.added_at as addedAt
         FROM case_collaborators c
         JOIN users u ON u.id = c.user_id
         JOIN users ab ON ab.id = c.added_by
         WHERE c.incident_id = ?
         ORDER BY c.added_at DESC`
      )
      .all(incidentId) as Array<{ userId: string; userName: string; userEmail: string; addedByName: string; addedAt: string }>;
    const collaborators: NonNullable<IncidentDetail['collaborators']> = collaboratorsRaw.map((c) => ({
      ...c,
      roles: getUserRoles(c.userId),
    }));

    const detail: IncidentDetail = {
      ...summary,
      contactInfo: summary.isConfidential && summary.reporterEmail === null ? null : raw.contact_info ? String(raw.contact_info) : null,
      sourceTimestamp: raw.source_timestamp ? String(raw.source_timestamp) : null,
      statusHistory,
      assignments,
      notes,
      actions,
      recoveryResults,
      evidence,
      evidenceAccessLogs,
      closures,
      reopens,
      postIncidentReview: reviewRow
        ? {
            ...reviewRow,
            overdue: !reviewRow.completedAt && new Date(reviewRow.dueAt).getTime() < Date.now(),
          }
        : null,
      legalDecision: legalRow
        ? {
            ...legalRow,
            notificationNeeded: legalRow.notificationNeeded === 1,
          }
        : null,
      sharingApprovals,
      escalations,
      threatLookups,
      evidenceAccessLevel,
      canManageAccess,
      ...(evidenceAccessGrants ? { evidenceAccessGrants } : {}),
      collaborators,
    };

    return { incident: detail, safeReporterView: false };
  }

  router.get('/incidents/:id', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const scoped = loadScopedIncidentDetail(ctx, req.params.id, req);
    if (!scoped) {
      // Return 404 to prevent IDOR enumeration
      return res.status(404).json({ error: 'Incident not found.' });
    }
    return res.json(scoped);
  });

  router.get('/incidents/:id/export-pdf', async (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const scoped = loadScopedIncidentDetail(ctx, req.params.id, req);
    if (!scoped) {
      return res.status(404).json({ error: 'Incident not found.' });
    }

    try {
      const pdfBuffer = await generateIncidentPdfBuffer({
        incident: scoped.incident,
        safeReporterView: scoped.safeReporterView,
        exportedByName: ctx.user.fullName,
        exportedByRoles: ctx.roles,
      });

      const safeFileId = scoped.incident.displayId.replace(/[^A-Za-z0-9_-]/g, '');
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'incident_pdf_exported',
        targetType: 'incident',
        targetId: req.params.id,
        outcome: 'success',
        reason: `Exported PDF report for ${scoped.incident.displayId}${scoped.safeReporterView ? ' (reporter-safe view)' : ''}.`,
        ipHash: getClientIpHash(req),
      });

      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="TriageX-${safeFileId}-Report.pdf"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cache-Control', 'no-store');
      return res.send(pdfBuffer);
    } catch {
      return res.status(500).json({ error: 'Unable to generate PDF incident summary.' });
    }
  });

  // Real PDF acknowledgement receipt strictly from persisted DB row (Fix 11)
  router.get('/incidents/:id/receipt.pdf', async (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const scoped = loadScopedIncidentDetail(ctx, req.params.id, req);
    if (!scoped) {
      return res.status(404).json({ error: 'Incident not found.' });
    }

    try {
      const services = new CimsServiceContainer(db);
      const reporterRow = db
        .prepare('SELECT reporter_id FROM incidents WHERE id = ?')
        .get(req.params.id) as { reporter_id: string | null } | undefined;
      const reporterRoles = reporterRow?.reporter_id
        ? (db.prepare('SELECT role FROM user_roles WHERE user_id = ?').all(reporterRow.reporter_id) as Array<{ role: RoleName }>).map((r) => r.role)
        : [];

      const { buffer, sha256 } = await services.receiptPdf.build({
        incident: scoped.incident,
        hideReporterIdentity:
          scoped.safeReporterView ||
          (scoped.incident.isConfidential &&
            !canSeeConfidentialReporter(ctx.roles, ctx.userId, {
              isConfidential: scoped.incident.isConfidential,
              reporterId: scoped.incident.reporterId,
              ownerId: scoped.incident.ownerId,
            })),
        reporterRoleLabels: reporterRoles,
        targets: {
          triageHighMin: getPolicyValue<number>('triage_target_high_min', 60),
          triageOtherMin: getPolicyValue<number>('triage_target_other_min', 240),
          escalationCriticalMin: getPolicyValue<number>('escalation_critical_min', 15),
          escalationHighMin: getPolicyValue<number>('escalation_high_min', 60),
        },
      });

      const safeFileId = scoped.incident.displayId.replace(/[^A-Za-z0-9_-]/g, '');
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'incident_receipt_downloaded',
        targetType: 'incident',
        targetId: req.params.id,
        outcome: 'success',
        reason: `Downloaded PDF acknowledgement receipt for ${scoped.incident.displayId} (sha256:${sha256.slice(0, 12)}).`,
        ipHash: getClientIpHash(req),
      });

      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="TriageX-${safeFileId}-Receipt.pdf"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Receipt-SHA256', sha256);
      res.setHeader('Cache-Control', 'no-store');
      return res.send(buffer);
    } catch {
      return res.status(500).json({ error: 'Unable to generate report receipt right now.' });
    }
  });

  router.post('/incidents/:id/triage', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Incident not found.' });

    const raw = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!raw) return res.status(404).json({ error: 'Incident not found.' });

    const rule1 = canTriage({
      actorId: ctx.userId,
      actorRoles: ctx.roles,
      reporterId: String(raw.reporter_id),
      currentStatus: String(raw.status) as IncidentStatus,
    });
    if (!rule1.ok) return res.status(403).json({ code: rule1.code, error: rule1.message });

    const parsed = triageSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid triage payload.' });

    const rule2 = canSetSeverity({ actorRoles: ctx.roles, reason: parsed.data.reason });
    if (!rule2.ok) return res.status(403).json({ code: rule2.code, error: rule2.message });

    const now = new Date().toISOString();
    const fromStatus = String(raw.status) as IncidentStatus;
    const { category, severity, reason, involvesRegulatedData, legalImpact } = parsed.data;

    db.prepare(
      `UPDATE incidents SET
        category = ?, severity = ?, status = 'triage', triaged_at = ?,
        involves_regulated_data = COALESCE(?, involves_regulated_data),
        legal_impact = COALESCE(?, legal_impact),
        row_version = row_version + 1
       WHERE id = ?`
    ).run(
      category,
      severity,
      now,
      involvesRegulatedData !== undefined ? (involvesRegulatedData ? 1 : 0) : null,
      legalImpact !== undefined ? (legalImpact ? 1 : 0) : null,
      req.params.id
    );

    if (fromStatus !== 'triage') {
      db.prepare(
        'INSERT INTO incident_status_history (id, incident_id, from_status, to_status, actor_id, reason, at) VALUES (?, ?, ?, ?, ?, ?, ?)'
      ).run(crypto.randomUUID(), req.params.id, fromStatus, 'triage', ctx.userId, reason, now);
    }

    // Critical/High immediate notification + escalation timer (FR-17, BR-12)
    if (severity === 'critical' || severity === 'high') {
      const escMin = getPolicyValue<number>(severity === 'critical' ? 'escalation_critical_min' : 'escalation_high_min', severity === 'critical' ? 15 : 60);
      const dueAt = new Date(Date.now() + escMin * 60_000).toISOString();
      const existingEsc = db.prepare('SELECT id FROM escalations WHERE incident_id = ? AND acknowledged_at IS NULL').get(req.params.id);
      if (!existingEsc) {
        db.prepare('INSERT INTO escalations (id, incident_id, level, due_at) VALUES (?, ?, ?, ?)').run(
          crypto.randomUUID(),
          req.params.id,
          severity,
          dueAt
        );
      }
      const managers = db.prepare("SELECT user_id FROM user_roles WHERE role = 'security_manager'").all() as Array<{ user_id: string }>;
      for (const m of managers) {
        createNotification({
          incidentId: req.params.id,
          recipientId: m.user_id,
          event: 'severity_escalated',
          message: `${severity.toUpperCase()} incident ${String(raw.display_id)} requires acknowledgement within ${escMin} minutes.`,
        });
      }
    }

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'incident_triaged',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: `Severity=${severity}, Category=${category}. ${reason}`,
      ipHash: getClientIpHash(req),
    });

    defaultRealtimeHub.broadcastThreatUpdate({
      reason: 'incident_triaged',
      displayId: String(raw.display_id),
      status: 'triage',
      severity,
    });

    return res.json({ ok: true });
  });

  router.post('/incidents/:id/assign', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Incident not found.' });

    const raw = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!raw) return res.status(404).json({ error: 'Incident not found.' });

    const parsed = assignSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid assignment.' });

    const target = loadUserProfile(parsed.data.ownerId);
    if (!target) return res.status(404).json({ error: 'Target responder not found.' });

    const rule = canAssign({
      actorId: ctx.userId,
      actorRoles: ctx.roles,
      reporterId: String(raw.reporter_id),
      targetRoles: target.roles,
      targetActive: target.isActive,
      reason: parsed.data.reason,
    });
    if (!rule.ok) return res.status(403).json({ code: rule.code, error: rule.message });

    if (raw.severity) {
      const sevRule = canAssignIncidentSeverityToResponder(db, target.id, String(raw.severity) as SeverityLevel);
      if (!sevRule.allowed) {
        return res.status(403).json({ code: 'RESPONDER_LEVEL_INSUFFICIENT', error: sevRule.reason });
      }
    }

    const currentStatus = String(raw.status) as IncidentStatus;
    if (!['triage', 'assigned', 'investigating'].includes(currentStatus)) {
      return res.status(400).json({ error: 'Triage the incident before assigning an Incident Response owner.' });
    }

    const now = new Date().toISOString();
    const nextStatus: IncidentStatus = currentStatus === 'triage' ? 'assigned' : currentStatus;
    const team = parsed.data.ownerTeam ?? target.department;

    db.prepare('UPDATE incidents SET owner_id = ?, owner_team = ?, status = ?, row_version = row_version + 1 WHERE id = ?').run(
      target.id,
      team,
      nextStatus,
      req.params.id
    );

    db.prepare(
      'INSERT INTO incident_assignments (id, incident_id, assignee_user_id, assignee_team, assigned_by, reason, at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).run(crypto.randomUUID(), req.params.id, target.id, team, ctx.userId, parsed.data.reason, now);

    if (nextStatus !== currentStatus) {
      db.prepare(
        'INSERT INTO incident_status_history (id, incident_id, from_status, to_status, actor_id, reason, at) VALUES (?, ?, ?, ?, ?, ?, ?)'
      ).run(crypto.randomUUID(), req.params.id, currentStatus, nextStatus, ctx.userId, parsed.data.reason, now);
    }

    createNotification({
      incidentId: req.params.id,
      recipientId: target.id,
      event: 'incident_assigned',
      message: `You were assigned incident ${String(raw.display_id)}.`,
    });

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'incident_assigned',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: `Assigned to ${target.fullName}. ${parsed.data.reason}`,
      ipHash: getClientIpHash(req),
    });

    defaultRealtimeHub.broadcastThreatUpdate({
      reason: 'incident_assigned',
      displayId: String(raw.display_id),
      status: nextStatus,
      severity: raw.severity ? String(raw.severity) : null,
    });

    return res.json({ ok: true });
  });

  router.post('/incidents/:id/reject', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Incident not found.' });
    if (!hasPermission(ctx.roles, 'severity_set')) {
      return res.status(403).json({ error: 'Only Security Analysts or Security Manager / CISO can reject invalid reports.' });
    }
    const raw = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!raw) return res.status(404).json({ error: 'Incident not found.' });
    if (String(raw.reporter_id) === ctx.userId) {
      return res.status(403).json({ error: 'Conflict of interest: you cannot reject your own report.' });
    }
    if (!['reported', 'triage'].includes(String(raw.status))) {
      return res.status(400).json({ error: 'Only Reported or Triage incidents can be rejected.' });
    }

    const parsed = rejectSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Reason required.' });

    const now = new Date().toISOString();
    db.prepare("UPDATE incidents SET status = 'rejected', rejection_reason = ?, row_version = row_version + 1 WHERE id = ?").run(
      parsed.data.reason,
      req.params.id
    );
    db.prepare(
      'INSERT INTO incident_status_history (id, incident_id, from_status, to_status, actor_id, reason, at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).run(crypto.randomUUID(), req.params.id, String(raw.status), 'rejected', ctx.userId, parsed.data.reason, now);

    createNotification({
      incidentId: req.params.id,
      recipientId: String(raw.reporter_id),
      event: 'report_rejected',
      message: `Report ${String(raw.display_id)} was closed as non-actionable after analyst review.`,
    });

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'incident_rejected',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: parsed.data.reason,
      ipHash: getClientIpHash(req),
    });
    defaultRealtimeHub.broadcastThreatUpdate({
      reason: 'incident_rejected',
      displayId: String(raw.display_id),
      status: 'rejected',
      severity: raw.severity ? String(raw.severity) : null,
    });
    return res.json({ ok: true });
  });

  router.post('/incidents/:id/link-duplicate', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'assignment')) {
      return res.status(403).json({ error: 'Only Security Analysts or Security Manager / CISO can link duplicates.' });
    }
    const parsed = linkDuplicateSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid duplicate link.' });
    if (req.params.id === parsed.data.originalIncidentId) {
      return res.status(400).json({ error: 'An incident cannot be linked as a duplicate of itself.' });
    }

    db.prepare('UPDATE incidents SET duplicate_of = ?, row_version = row_version + 1 WHERE id = ?').run(
      parsed.data.originalIncidentId,
      req.params.id
    );
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'incident_duplicate_linked',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: `Linked to ${parsed.data.originalIncidentId}. ${parsed.data.reason}`,
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true });
  });

  router.post('/incidents/:id/transition', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Incident not found.' });

    const raw = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!raw || !canUserAccessIncident(ctx, raw)) {
      return res.status(404).json({ error: 'Incident not found.' });
    }

    const parsed = transitionSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid status transition.' });

    const containmentCount = (
      db
        .prepare("SELECT COUNT(*) as c FROM response_actions WHERE incident_id = ? AND type = 'containment' AND approval_status != 'denied'")
        .get(req.params.id) as { c: number }
    ).c;

    const remediationCount = (
      db
        .prepare("SELECT COUNT(*) as c FROM response_actions WHERE incident_id = ? AND type = 'remediation' AND approval_status != 'denied'")
        .get(req.params.id) as { c: number }
    ).c;

    const verifiedRecoveryCount = (
      db
        .prepare("SELECT COUNT(*) as c FROM recovery_results WHERE incident_id = ? AND status = 'verified_success'")
        .get(req.params.id) as { c: number }
    ).c;

    const rule = canTransition({
      actorRoles: ctx.roles,
      fromStatus: String(raw.status) as IncidentStatus,
      toStatus: parsed.data.toStatus,
      hasOwner: Boolean(raw.owner_id),
      containmentCount,
      remediationCount,
      hasVerifiedRecovery: verifiedRecoveryCount > 0,
      reason: parsed.data.reason,
    });

    if (!rule.ok) {
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'status_transition_blocked',
        targetType: 'incident',
        targetId: req.params.id,
        outcome: 'denied',
        reason: `${rule.code}: ${rule.message}`,
        ipHash: getClientIpHash(req),
      });
      return res.status(400).json({ code: rule.code, error: rule.message });
    }

    const now = new Date().toISOString();
    db.prepare('UPDATE incidents SET status = ?, row_version = row_version + 1 WHERE id = ?').run(
      parsed.data.toStatus,
      req.params.id
    );
    db.prepare(
      'INSERT INTO incident_status_history (id, incident_id, from_status, to_status, actor_id, reason, at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).run(crypto.randomUUID(), req.params.id, String(raw.status), parsed.data.toStatus, ctx.userId, parsed.data.reason, now);

    createNotification({
      incidentId: req.params.id,
      recipientId: String(raw.reporter_id),
      event: 'status_changed',
      message: `Report ${String(raw.display_id)} status is now ${STATUS_LABELS[parsed.data.toStatus]}.`,
    });

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'incident_status_changed',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: `${String(raw.status)} -> ${parsed.data.toStatus}. ${parsed.data.reason}`,
      ipHash: getClientIpHash(req),
    });

    defaultRealtimeHub.broadcastThreatUpdate({
      reason: parsed.data.toStatus === 'resolved' ? 'incident_resolved' : 'incident_transitioned',
      displayId: String(raw.display_id),
      status: parsed.data.toStatus,
      severity: raw.severity ? String(raw.severity) : null,
    });

    return res.json({ ok: true });
  });

  router.post('/incidents/:id/notes', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'notes_actions')) {
      return res.status(403).json({ error: 'Not authorized to add investigation notes.' });
    }
    const raw = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!raw || !canUserAccessIncident(ctx, raw)) return res.status(404).json({ error: 'Incident not found.' });
    if (String(raw.status) === 'closed') return res.status(400).json({ error: 'Closed incidents are read-only.' });

    const parsed = noteSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid note.' });

    const now = new Date().toISOString();
    db.prepare('INSERT INTO incident_notes (id, incident_id, author_id, kind, body, corrects_id, at) VALUES (?, ?, ?, ?, ?, ?, ?)').run(
      crypto.randomUUID(),
      req.params.id,
      ctx.userId,
      parsed.data.kind,
      parsed.data.body,
      parsed.data.correctsId ?? null,
      now
    );

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'investigation_note_added',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: `Kind=${parsed.data.kind}`,
      ipHash: getClientIpHash(req),
    });
    return res.status(201).json({ ok: true });
  });

  router.post('/incidents/:id/actions', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'notes_actions') && !hasPermission(ctx.roles, 'live_action_request')) {
      return res.status(403).json({ error: 'Not authorized to record response actions.' });
    }
    const raw = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!raw || !canUserAccessIncident(ctx, raw)) return res.status(404).json({ error: 'Incident not found.' });
    if (String(raw.status) === 'closed') return res.status(400).json({ error: 'Closed incidents are read-only.' });

    const parsed = responseActionSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid action.' });

    const now = new Date().toISOString();
    const affectsLive = parsed.data.affectsLiveSystem;
    const approvalStatus = affectsLive ? 'pending' : 'approved';

    db.prepare(
      `INSERT INTO response_actions (id, incident_id, type, description, affects_live_system, requested_by, approval_status, approved_by, approved_at, outcome, simulated, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`
    ).run(
      crypto.randomUUID(),
      req.params.id,
      parsed.data.type,
      parsed.data.description,
      affectsLive ? 1 : 0,
      ctx.userId,
      approvalStatus,
      affectsLive ? null : ctx.userId,
      affectsLive ? null : now,
      affectsLive ? null : 'Recorded non-live action.',
      now
    );

    if (affectsLive) {
      const approvers = db
        .prepare("SELECT DISTINCT user_id FROM user_roles WHERE role = 'security_manager'")
        .all() as Array<{ user_id: string }>;
      for (const ap of approvers) {
        if (ap.user_id !== ctx.userId) {
          createNotification({
            incidentId: req.params.id,
            recipientId: ap.user_id,
            event: 'approval_requested',
            message: `Live-system ${parsed.data.type} action on ${String(raw.display_id)} awaits approval.`,
          });
        }
      }
    }

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: affectsLive ? 'live_action_requested' : 'response_action_recorded',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: `${parsed.data.type}: ${parsed.data.description.slice(0, 100)}`,
      ipHash: getClientIpHash(req),
    });

    defaultRealtimeHub.broadcastThreatUpdate({
      reason: 'action_updated',
      displayId: String(raw.display_id),
      status: String(raw.status),
      severity: raw.severity ? String(raw.severity) : null,
    });

    return res.status(201).json({ ok: true, approvalStatus });
  });

  router.post('/incidents/:id/actions/:actionId/decide', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!requireStepUp(ctx, res)) return;

    const raw = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!raw) return res.status(404).json({ error: 'Incident not found.' });

    const actionRow = db.prepare('SELECT * FROM response_actions WHERE id = ? AND incident_id = ?').get(req.params.actionId, req.params.id) as
      | Record<string, unknown>
      | undefined;
    if (!actionRow) return res.status(404).json({ error: 'Action not found.' });

    const parsed = actionDecisionSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Reason required.' });

    const rule = canApproveAction({
      actorId: ctx.userId,
      actorRoles: ctx.roles,
      requestedById: String(actionRow.requested_by),
      reporterId: String(raw.reporter_id),
      currentApprovalStatus: String(actionRow.approval_status),
    });
    if (!rule.ok) {
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'live_action_decision_denied',
        targetType: 'response_action',
        targetId: req.params.actionId,
        outcome: 'denied',
        reason: rule.message,
        ipHash: getClientIpHash(req),
      });
      return res.status(403).json({ code: rule.code, error: rule.message });
    }

    const fw = db.prepare("SELECT enabled, status FROM connectors WHERE name = 'firewall'").get() as
      | { enabled: number; status: string }
      | undefined;
    const now = new Date().toISOString();
    let finalStatus = parsed.data.decision;
    let outcome = parsed.data.reason;

    if (parsed.data.decision === 'approved') {
      if (fw && (fw.enabled === 0 || fw.status === 'unavailable')) {
        finalStatus = 'approved';
        outcome = `SIMULATED: Approved (${parsed.data.reason}). Connector currently offline — execution queued.`;
      } else {
        finalStatus = 'approved';
        outcome = `SIMULATED: Executed containment/remediation rule via simulated infrastructure connector. (${parsed.data.reason})`;
        // Update connector last_seen_at
        db.prepare("UPDATE connectors SET last_seen_at = ? WHERE name = 'firewall'").run(now);
      }
    }

    db.prepare(
      'UPDATE response_actions SET approval_status = ?, approved_by = ?, approved_at = ?, outcome = ? WHERE id = ?'
    ).run(parsed.data.decision === 'approved' ? 'simulated_executed' : 'denied', ctx.userId, now, outcome, req.params.actionId);

    createNotification({
      incidentId: req.params.id,
      recipientId: String(actionRow.requested_by),
      event: 'live_action_decided',
      message: `Your live-system action on ${String(raw.display_id)} was ${parsed.data.decision}.`,
    });

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: `live_action_${parsed.data.decision}`,
      targetType: 'response_action',
      targetId: req.params.actionId,
      outcome: 'success',
      reason: parsed.data.reason,
      ipHash: getClientIpHash(req),
    });

    defaultRealtimeHub.broadcastThreatUpdate({
      reason: 'action_updated',
      displayId: String(raw.display_id),
      status: String(raw.status),
      severity: raw.severity ? String(raw.severity) : null,
    });

    return res.json({ ok: true, status: finalStatus, outcome });
  });

  router.post('/incidents/:id/recovery', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('incident_response') && !ctx.roles.includes('it_admin') && !ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Not authorized to record recovery verification.' });
    }
    const raw = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!raw || !canUserAccessIncident(ctx, raw)) return res.status(404).json({ error: 'Incident not found.' });

    const parsed = recoveryResultSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid recovery result.' });

    const now = new Date().toISOString();
    db.prepare(
      'INSERT INTO recovery_results (id, incident_id, source, status, system_name, entered_by, notes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(
      crypto.randomUUID(),
      req.params.id,
      parsed.data.source,
      parsed.data.status,
      parsed.data.systemName,
      ctx.userId,
      parsed.data.notes ?? null,
      now
    );

    if (parsed.data.status === 'failed') {
      const managers = db
        .prepare("SELECT DISTINCT user_id FROM user_roles WHERE role = 'security_manager'")
        .all() as Array<{ user_id: string }>;
      for (const m of managers) {
        createNotification({
          incidentId: req.params.id,
          recipientId: m.user_id,
          event: 'recovery_failed',
          message: `Recovery verification FAILED for ${String(raw.display_id)} (${parsed.data.systemName}). New approved plan required.`,
        });
      }
    }

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'recovery_result_recorded',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: parsed.data.status === 'verified_success' ? 'success' : 'failed',
      reason: `${parsed.data.source}: ${parsed.data.systemName}`,
      ipHash: getClientIpHash(req),
    });

    return res.status(201).json({ ok: true });
  });

  router.post('/incidents/:id/close', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!requireStepUp(ctx, res)) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Incident not found.' });

    const raw = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!raw) return res.status(404).json({ error: 'Incident not found.' });

    const parsed = closeIncidentSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid closure details.' });

    const rule = canClose({
      actorId: ctx.userId,
      actorRoles: ctx.roles,
      reporterId: String(raw.reporter_id),
      ownerId: raw.owner_id ? String(raw.owner_id) : null,
      currentStatus: String(raw.status) as IncidentStatus,
      summary: parsed.data.summary,
      rootCause: parsed.data.rootCause,
      verificationResult: parsed.data.verificationResult,
    });
    if (!rule.ok) {
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'incident_close_denied',
        targetType: 'incident',
        targetId: req.params.id,
        outcome: 'denied',
        reason: rule.message,
        ipHash: getClientIpHash(req),
      });
      return res.status(403).json({ code: rule.code, error: rule.message });
    }

    const now = new Date().toISOString();
    db.prepare("UPDATE incidents SET status = 'closed', closed_at = ?, row_version = row_version + 1 WHERE id = ?").run(
      now,
      req.params.id
    );
    db.prepare(
      'INSERT INTO closures (id, incident_id, summary, root_cause, verification_result, closed_by, closed_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).run(
      crypto.randomUUID(),
      req.params.id,
      parsed.data.summary,
      parsed.data.rootCause,
      parsed.data.verificationResult,
      ctx.userId,
      now
    );
    db.prepare(
      'INSERT INTO incident_status_history (id, incident_id, from_status, to_status, actor_id, reason, at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).run(crypto.randomUUID(), req.params.id, 'resolved', 'closed', ctx.userId, 'Incident formally closed after verification.', now);

    // FR-27: schedule 14-day post-incident review for Critical/High
    const sev = String(raw.severity ?? '');
    if (sev === 'critical' || sev === 'high') {
      const dueDays = getPolicyValue<number>('review_due_days', 14);
      const dueAt = new Date(Date.now() + dueDays * 86400_000).toISOString();
      const existingReview = db.prepare('SELECT id FROM post_incident_reviews WHERE incident_id = ?').get(req.params.id);
      if (!existingReview) {
        db.prepare('INSERT INTO post_incident_reviews (id, incident_id, due_at) VALUES (?, ?, ?)').run(
          crypto.randomUUID(),
          req.params.id,
          dueAt
        );
      }
    }

    createNotification({
      incidentId: req.params.id,
      recipientId: String(raw.reporter_id),
      event: 'incident_closed',
      message: `Report ${String(raw.display_id)} has been closed.`,
    });

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'incident_closed',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: parsed.data.summary.slice(0, 120),
      ipHash: getClientIpHash(req),
    });

    defaultRealtimeHub.broadcastThreatUpdate({
      reason: 'incident_closed',
      displayId: String(raw.display_id),
      status: 'closed',
      severity: raw.severity ? String(raw.severity) : null,
    });

    return res.json({ ok: true });
  });

  router.post('/incidents/:id/reopen', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!requireStepUp(ctx, res)) return;
    const raw = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!raw) return res.status(404).json({ error: 'Incident not found.' });

    const parsed = reopenIncidentSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Reason required.' });

    const rule = canReopen({
      actorRoles: ctx.roles,
      currentStatus: String(raw.status) as IncidentStatus,
      reason: parsed.data.reason,
    });
    if (!rule.ok) return res.status(403).json({ code: rule.code, error: rule.message });

    const now = new Date().toISOString();
    db.prepare("UPDATE incidents SET status = 'investigating', closed_at = NULL, row_version = row_version + 1 WHERE id = ?").run(
      req.params.id
    );
    db.prepare('INSERT INTO reopens (id, incident_id, reason, reopened_by, reopened_at) VALUES (?, ?, ?, ?, ?)').run(
      crypto.randomUUID(),
      req.params.id,
      parsed.data.reason,
      ctx.userId,
      now
    );
    db.prepare(
      'INSERT INTO incident_status_history (id, incident_id, from_status, to_status, actor_id, reason, at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).run(crypto.randomUUID(), req.params.id, 'closed', 'investigating', ctx.userId, `Reopened: ${parsed.data.reason}`, now);

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'incident_reopened',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: parsed.data.reason,
      ipHash: getClientIpHash(req),
    });

    defaultRealtimeHub.broadcastThreatUpdate({
      reason: 'incident_reopened',
      displayId: String(raw.display_id),
      status: 'investigating',
      severity: raw.severity ? String(raw.severity) : null,
    });

    return res.json({ ok: true });
  });

  router.post('/incidents/:id/review', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'post_incident_review')) {
      return res.status(403).json({ error: 'Only Security Manager / CISO can submit post-incident reviews.' });
    }
    const parsed = postIncidentReviewSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Review text required.' });

    const now = new Date().toISOString();
    const existing = db.prepare('SELECT id FROM post_incident_reviews WHERE incident_id = ?').get(req.params.id);
    if (existing) {
      db.prepare('UPDATE post_incident_reviews SET completed_at = ?, body = ?, author_id = ? WHERE incident_id = ?').run(
        now,
        parsed.data.body,
        ctx.userId,
        req.params.id
      );
    } else {
      db.prepare('INSERT INTO post_incident_reviews (id, incident_id, due_at, completed_at, body, author_id) VALUES (?, ?, ?, ?, ?, ?)').run(
        crypto.randomUUID(),
        req.params.id,
        now,
        now,
        parsed.data.body,
        ctx.userId
      );
    }

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'post_incident_review_completed',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      ipHash: getClientIpHash(req),
    });

    return res.json({ ok: true });
  });

  router.post('/incidents/:id/legal-decision', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'legal_decision')) {
      return res.status(403).json({ error: 'Only Security Manager / CISO or Executive can record legal notification decisions.' });
    }
    const parsed = legalDecisionSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid decision.' });

    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO legal_notification_decisions (id, incident_id, notification_needed, decided_by, decided_at, note)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(incident_id) DO UPDATE SET notification_needed = excluded.notification_needed, decided_by = excluded.decided_by, decided_at = excluded.decided_at, note = excluded.note`
    ).run(crypto.randomUUID(), req.params.id, parsed.data.notificationNeeded ? 1 : 0, ctx.userId, now, parsed.data.note);

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'legal_notification_decided',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: `Needed=${parsed.data.notificationNeeded}. ${parsed.data.note}`,
      ipHash: getClientIpHash(req),
    });

    return res.json({ ok: true });
  });

  router.post('/incidents/:id/sharing-approval', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!requireStepUp(ctx, res)) return;
    if (!hasPermission(ctx.roles, 'reports_approve_sharing')) {
      return res.status(403).json({ error: 'Only Security Manager / CISO can approve external sharing.' });
    }
    const parsed = sharingApprovalSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid sharing approval.' });

    db.prepare('INSERT INTO sharing_approvals (id, incident_id, approved_by, sharing_level, recipient_label, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(
      crypto.randomUUID(),
      req.params.id,
      ctx.userId,
      parsed.data.sharingLevel,
      parsed.data.recipientLabel,
      new Date().toISOString()
    );

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'external_sharing_approved',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: `Level=${parsed.data.sharingLevel} to ${parsed.data.recipientLabel}`,
      ipHash: getClientIpHash(req),
    });
    return res.status(201).json({ ok: true });
  });

  router.post('/incidents/:id/acknowledge', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('security_manager') && !ctx.roles.includes('it_admin')) {
      return res.status(403).json({ error: 'Only Security Manager / CISO or IT / ID Administrator can acknowledge escalations.' });
    }
    const now = new Date().toISOString();
    db.prepare('UPDATE escalations SET acknowledged_at = ?, acknowledged_by = ? WHERE incident_id = ? AND acknowledged_at IS NULL').run(
      now,
      ctx.userId,
      req.params.id
    );
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'escalation_acknowledged',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      ipHash: getClientIpHash(req),
    });
    defaultRealtimeHub.broadcastThreatUpdate({
      reason: 'escalation_ack',
    });
    return res.json({ ok: true });
  });

  // 4. Evidence Vault (FR-11, NFR-05, NFR-22)
  router.post('/incidents/:id/evidence', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'evidence_upload')) {
      return res.status(403).json({ error: 'Not authorized to upload evidence.' });
    }
    const raw = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!raw || !canUserAccessIncident(ctx, raw)) return res.status(404).json({ error: 'Incident not found.' });
    if (String(raw.status) === 'closed') return res.status(400).json({ error: 'Closed incidents are read-only.' });

    const originalName = String(req.body?.fileName ?? '');
    const mimeType = String(req.body?.mimeType ?? '');
    const contentBase64 = String(req.body?.contentBase64 ?? '');
    const restricted = Boolean(req.body?.restricted);

    if (!originalName || !contentBase64) {
      return res.status(400).json({ error: 'Evidence file name and content are required.' });
    }

    const buffer = Buffer.from(contentBase64, 'base64');
    const allowedExt = getPolicyValue<string[]>('evidence_allowed_types', ['pdf', 'png', 'jpg', 'jpeg', 'txt', 'log', 'csv', 'pcap', 'eml', 'zip']);
    const maxMb = getPolicyValue<number>('evidence_max_mb', 10);

    const guard = validateEvidenceUpload({
      originalName,
      mimeType,
      buffer,
      allowedExtensions: allowedExt,
      maxBytes: maxMb * 1024 * 1024,
    });

    if (!guard.ok) {
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'evidence_upload_rejected',
        targetType: 'incident',
        targetId: req.params.id,
        outcome: 'denied',
        reason: guard.message,
        ipHash: getClientIpHash(req),
      });
      return res.status(400).json({ error: guard.message });
    }

    // Warn/prevent duplicate digest on same incident
    const dupDigest = db
      .prepare('SELECT id, original_name FROM evidence WHERE incident_id = ? AND sha256 = ?')
      .get(req.params.id, guard.sha256) as { id: string; original_name: string } | undefined;
    if (dupDigest) {
      return res.status(409).json({
        error: 'An identical evidence file (matching file fingerprint) already exists on this case.',
      });
    }

    const evId = crypto.randomUUID();
    const storageName = `${evId}.${guard.ext}`;
    const targetPath = resolveEvidencePath(storageName);
    fs.writeFileSync(targetPath, buffer);

    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO evidence (id, incident_id, storage_name, original_name, mime, size_bytes, sha256, uploader_id, uploaded_at, restricted)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(evId, req.params.id, storageName, guard.safeOriginalName, mimeType || 'application/octet-stream', buffer.length, guard.sha256, ctx.userId, now, restricted ? 1 : 0);

    db.prepare(
      'INSERT INTO evidence_access_log (id, evidence_id, user_id, action, at, hash_verified) VALUES (?, ?, ?, ?, ?, 1)'
    ).run(crypto.randomUUID(), evId, ctx.userId, 'uploaded', now);

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'evidence_uploaded',
      targetType: 'evidence',
      targetId: evId,
      outcome: 'success',
      reason: `${guard.safeOriginalName} (${guard.sha256.slice(0, 12)}...)`,
      ipHash: getClientIpHash(req),
    });

    return res.status(201).json({ id: evId, sha256: guard.sha256, originalName: guard.safeOriginalName });
  });

  router.get('/evidence/:id/download', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Evidence not found.' });

    const ev = db
      .prepare('SELECT e.*, i.reporter_id, i.owner_id, i.wing_team_id FROM evidence e JOIN incidents i ON e.incident_id = i.id WHERE e.id = ?')
      .get(req.params.id) as Record<string, unknown> | undefined;
    if (!ev) return res.status(404).json({ error: 'Evidence not found.' });

    const allowed = canDownloadEvidenceFile(
      db,
      { userId: ctx.userId, roles: ctx.roles, isVerifiedExternal: ctx.user.isVerifiedExternal },
      {
        incidentId: String(ev.incident_id),
        ownerId: ev.owner_id ? String(ev.owner_id) : null,
        reporterId: String(ev.reporter_id),
        uploaderId: String(ev.uploader_id),
        restricted: Number(ev.restricted) === 1,
      }
    );

    if (!allowed) {
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'evidence_download_denied',
        targetType: 'evidence',
        targetId: req.params.id,
        outcome: 'denied',
        reason: 'Missing case evidence download access.',
        ipHash: getClientIpHash(req),
      });
      return res.status(403).json({ error: 'You do not have access to this evidence. Ask the Case Lead.' });
    }

    const filePath = resolveEvidencePath(String(ev.storage_name));
    if (!fs.existsSync(filePath)) {
      return res.status(404).json({ error: 'Evidence file missing from storage vault.' });
    }

    const buf = fs.readFileSync(filePath);
    const actualHash = sha256Hex(buf);
    const hashVerified = constantTimeEqual(actualHash, String(ev.sha256));

    const now = new Date().toISOString();
    db.prepare(
      'INSERT INTO evidence_access_log (id, evidence_id, user_id, action, at, hash_verified) VALUES (?, ?, ?, ?, ?, ?)'
    ).run(crypto.randomUUID(), req.params.id, ctx.userId, 'downloaded', now, hashVerified ? 1 : 0);

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: hashVerified ? 'evidence_accessed' : 'evidence_integrity_mismatch',
      targetType: 'evidence',
      targetId: req.params.id,
      outcome: hashVerified ? 'success' : 'failed',
      reason: hashVerified ? 'File fingerprint verified on download.' : 'File fingerprint mismatch detected!',
      ipHash: getClientIpHash(req),
    });

    if (!hashVerified) {
      return res.status(409).json({ error: 'Integrity alert: evidence file fingerprint mismatch detected and recorded.' });
    }

    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${String(ev.original_name).replace(/"/g, '')}"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.send(buf);
  });

  // Unit 8: View-only evidence stream (logs 'viewed' event, no attachment download prompt)
  router.get('/evidence/:id/view', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Evidence not found.' });

    const ev = db
      .prepare('SELECT e.*, i.reporter_id, i.owner_id FROM evidence e JOIN incidents i ON e.incident_id = i.id WHERE e.id = ?')
      .get(req.params.id) as Record<string, unknown> | undefined;
    if (!ev) return res.status(404).json({ error: 'Evidence not found.' });

    const level = getCaseEvidenceAccessLevel(
      db,
      { userId: ctx.userId, roles: ctx.roles, isVerifiedExternal: ctx.user.isVerifiedExternal },
      {
        id: String(ev.incident_id),
        ownerId: ev.owner_id ? String(ev.owner_id) : null,
        reporterId: String(ev.reporter_id),
      }
    );
    const isOwnNonRestricted =
      String(ev.reporter_id) === ctx.userId &&
      String(ev.uploader_id) === ctx.userId &&
      Number(ev.restricted) === 0;
    if (level !== 'manage' && level !== 'download' && level !== 'view' && !isOwnNonRestricted) {
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'evidence_view_denied',
        targetType: 'evidence',
        targetId: req.params.id,
        outcome: 'denied',
        reason: 'Missing case evidence view access.',
        ipHash: getClientIpHash(req),
      });
      return res.status(403).json({ error: 'You do not have access to this evidence. Ask the Case Lead.' });
    }

    const filePath = resolveEvidencePath(String(ev.storage_name));
    if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'Evidence file missing from storage vault.' });
    const buf = fs.readFileSync(filePath);
    const hashVerified = constantTimeEqual(sha256Hex(buf), String(ev.sha256));
    const now = new Date().toISOString();
    db.prepare(
      'INSERT INTO evidence_access_log (id, evidence_id, user_id, action, at, hash_verified) VALUES (?, ?, ?, ?, ?, ?)'
    ).run(crypto.randomUUID(), req.params.id, ctx.userId, 'viewed', now, hashVerified ? 1 : 0);
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'evidence_viewed',
      targetType: 'evidence',
      targetId: req.params.id,
      outcome: hashVerified ? 'success' : 'failed',
      reason: 'Viewed evidence file.',
      ipHash: getClientIpHash(req),
    });
    const safeMime = /^(image\/(png|jpeg|webp)|application\/pdf|text\/plain)$/.test(String(ev.mime))
      ? String(ev.mime)
      : 'text/plain; charset=utf-8';
    res.setHeader('Content-Type', safeMime);
    res.setHeader('Content-Disposition', 'inline');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    return res.send(buf);
  });

  // Unit 8: Case Access panel — list eligible staff, grants, and collaborators
  router.get('/incidents/:id/access', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Incident not found.' });
    const raw = db.prepare('SELECT id, owner_id, reporter_id FROM incidents WHERE id = ?').get(req.params.id) as
      | { id: string; owner_id: string | null; reporter_id: string }
      | undefined;
    if (!raw) return res.status(404).json({ error: 'Incident not found.' });
    if (!canManageEvidenceAccess({ userId: ctx.userId, roles: ctx.roles }, { ownerId: raw.owner_id })) {
      return res.status(403).json({ error: 'Only the CISO or Case Lead can manage case access.' });
    }
    const grants = db
      .prepare(
        `SELECT g.id, g.user_id as userId, u.full_name as userName, u.email as userEmail,
                g.permission, g.reason, gu.full_name as grantedByName, g.granted_at as grantedAt,
                g.revoked_at as revokedAt, ru.full_name as revokedByName, g.revoke_reason as revokeReason
         FROM case_evidence_access g
         JOIN users u ON u.id = g.user_id
         JOIN users gu ON gu.id = g.granted_by
         LEFT JOIN users ru ON ru.id = g.revoked_by
         WHERE g.incident_id = ?
         ORDER BY g.granted_at DESC`
      )
      .all(req.params.id);
    const collaborators = db
      .prepare(
        `SELECT c.user_id as userId, u.full_name as userName, u.email as userEmail,
                ab.full_name as addedByName, c.added_at as addedAt
         FROM case_collaborators c
         JOIN users u ON u.id = c.user_id
         JOIN users ab ON ab.id = c.added_by
         WHERE c.incident_id = ?
         ORDER BY c.added_at DESC`
      )
      .all(req.params.id) as Array<{ userId: string; userName: string; userEmail: string; addedByName: string; addedAt: string }>;
    const staff = db
      .prepare(
        `SELECT DISTINCT u.id, u.full_name as fullName, u.email, u.department
         FROM users u
         JOIN user_roles ur ON ur.user_id = u.id
         WHERE u.is_active = 1 AND ur.role IN ('security_analyst','incident_response','security_manager','it_admin')
         ORDER BY u.full_name ASC`
      )
      .all() as Array<{ id: string; fullName: string; email: string; department: string }>;
    const wings = db
      .prepare('SELECT id, name, specialty FROM response_teams WHERE is_active = 1 ORDER BY name ASC')
      .all();

    return res.json({
      grants,
      collaborators: collaborators.map((c) => ({ ...c, roles: getUserRoles(c.userId) })),
      eligibleUsers: staff.map((s) => ({ ...s, roles: getUserRoles(s.id) })),
      wings,
    });
  });

  // Unit 8: Grant evidence access (view or download) — CISO or Case Lead only; never self; never SysAdmin/IT Admin
  router.post('/incidents/:id/evidence-access', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Incident not found.' });
    const raw = db.prepare('SELECT id, display_id, owner_id FROM incidents WHERE id = ?').get(req.params.id) as
      | { id: string; display_id: string; owner_id: string | null }
      | undefined;
    if (!raw) return res.status(404).json({ error: 'Incident not found.' });
    if (!canManageEvidenceAccess({ userId: ctx.userId, roles: ctx.roles }, { ownerId: raw.owner_id })) {
      return res.status(403).json({ error: 'Only the CISO or Case Lead can grant evidence access.' });
    }
    const targetUserId = String(req.body?.userId ?? '').trim();
    const permission = req.body?.permission === 'download' ? 'download' : req.body?.permission === 'view' ? 'view' : '';
    const reason = String(req.body?.reason ?? '').trim();
    if (!RX.uuid.test(targetUserId) || !permission || reason.length < 5) {
      return res.status(400).json({ error: 'Select a person, choose view or download, and enter a reason (at least 5 characters).' });
    }
    if (targetUserId === ctx.userId) {
      return res.status(403).json({ error: 'You cannot give evidence access to yourself.' });
    }
    const targetRoles = getUserRoles(targetUserId);
    if (targetRoles.length === 0) {
      return res.status(404).json({ error: 'Person not found.' });
    }
    const isSecurityStaff = targetRoles.some((r) => r === 'security_analyst' || r === 'incident_response' || r === 'security_manager');
    if (!isSecurityStaff) {
      return res.status(403).json({
        error: 'Evidence access can only be granted to security staff (never to administrators or external accounts).',
      });
    }

    const grantId = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO case_evidence_access (id, incident_id, user_id, permission, reason, granted_by, granted_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(grantId, req.params.id, targetUserId, permission, reason, ctx.userId, now);

    // Ensure they can also open the case if not in the same wing
    db.prepare(
      'INSERT OR IGNORE INTO case_collaborators (incident_id, user_id, added_by, added_at) VALUES (?, ?, ?, ?)'
    ).run(req.params.id, targetUserId, ctx.userId, now);

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'evidence_access_granted',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: `Granted ${permission} to ${targetUserId}: ${reason}`,
      ipHash: getClientIpHash(req),
    });

    return res.status(201).json({ id: grantId, permission });
  });

  router.delete('/incidents/:id/evidence-access/:grantId', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id) || !RX.uuid.test(req.params.grantId)) {
      return res.status(404).json({ error: 'Grant not found.' });
    }
    const raw = db.prepare('SELECT id, owner_id FROM incidents WHERE id = ?').get(req.params.id) as
      | { id: string; owner_id: string | null }
      | undefined;
    if (!raw) return res.status(404).json({ error: 'Incident not found.' });
    if (!canManageEvidenceAccess({ userId: ctx.userId, roles: ctx.roles }, { ownerId: raw.owner_id })) {
      return res.status(403).json({ error: 'Only the CISO or Case Lead can remove evidence access.' });
    }
    const revokeReason = String(req.body?.reason ?? 'Access removed by Case Lead or CISO.').trim().slice(0, 300);
    const now = new Date().toISOString();
    const upd = db
      .prepare(
        'UPDATE case_evidence_access SET revoked_by = ?, revoked_at = ?, revoke_reason = ? WHERE id = ? AND incident_id = ? AND revoked_at IS NULL'
      )
      .run(ctx.userId, now, revokeReason, req.params.grantId, req.params.id);
    if (Number(upd.changes) === 0) {
      return res.status(404).json({ error: 'Active grant not found.' });
    }
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'evidence_access_revoked',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: `Revoked grant ${req.params.grantId}: ${revokeReason}`,
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true });
  });

  // Unit 6 & 8: Add/remove collaborator (e.g. IT Admin for technical fixes — NEVER grants evidence access)
  router.post('/incidents/:id/collaborators', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Incident not found.' });
    const raw = db.prepare('SELECT id, owner_id FROM incidents WHERE id = ?').get(req.params.id) as
      | { id: string; owner_id: string | null }
      | undefined;
    if (!raw) return res.status(404).json({ error: 'Incident not found.' });
    if (!canManageEvidenceAccess({ userId: ctx.userId, roles: ctx.roles }, { ownerId: raw.owner_id })) {
      return res.status(403).json({ error: 'Only the CISO or Case Lead can add people to a case.' });
    }
    const targetUserId = String(req.body?.userId ?? '').trim();
    if (!RX.uuid.test(targetUserId)) return res.status(400).json({ error: 'Select a valid person.' });
    const targetRoles = getUserRoles(targetUserId);
    if (!targetRoles.some((r) => r === 'security_analyst' || r === 'incident_response' || r === 'it_admin')) {
      return res.status(403).json({ error: 'Only security staff or IT Administrators can be added as case helpers.' });
    }
    db.prepare('INSERT OR IGNORE INTO case_collaborators (incident_id, user_id, added_by, added_at) VALUES (?, ?, ?, ?)').run(
      req.params.id,
      targetUserId,
      ctx.userId,
      new Date().toISOString()
    );
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'case_collaborator_added',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: `Added collaborator ${targetUserId} (no evidence access granted).`,
      ipHash: getClientIpHash(req),
    });
    return res.status(201).json({ ok: true });
  });

  router.delete('/incidents/:id/collaborators/:userId', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const raw = db.prepare('SELECT id, owner_id FROM incidents WHERE id = ?').get(req.params.id) as
      | { id: string; owner_id: string | null }
      | undefined;
    if (!raw) return res.status(404).json({ error: 'Incident not found.' });
    if (!canManageEvidenceAccess({ userId: ctx.userId, roles: ctx.roles }, { ownerId: raw.owner_id })) {
      return res.status(403).json({ error: 'Only the CISO or Case Lead can remove people from a case.' });
    }
    db.prepare('DELETE FROM case_collaborators WHERE incident_id = ? AND user_id = ?').run(req.params.id, req.params.userId);
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'case_collaborator_removed',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: `Removed collaborator ${req.params.userId}.`,
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true });
  });

  // Unit 8: Only the CISO appoints or changes the Case Lead (owner_id) and optional wing
  router.post('/incidents/:id/case-lead', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Only the Security Manager / CISO can appoint or change the Case Lead.' });
    }
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Incident not found.' });
    const raw = db.prepare('SELECT id FROM incidents WHERE id = ?').get(req.params.id);
    if (!raw) return res.status(404).json({ error: 'Incident not found.' });

    const caseLeadId = String(req.body?.userId ?? '').trim();
    const wingTeamId = req.body?.wingTeamId ? String(req.body.wingTeamId).trim() : null;
    const reason = String(req.body?.reason ?? '').trim();
    if (!RX.uuid.test(caseLeadId) || reason.length < 5) {
      return res.status(400).json({ error: 'Select a Case Lead and provide a reason (at least 5 characters).' });
    }
    const leadRoles = getUserRoles(caseLeadId);
    if (!leadRoles.some((r) => r === 'security_analyst' || r === 'incident_response' || r === 'security_manager')) {
      return res.status(400).json({ error: 'Case Lead must be a Security Analyst, Incident Responder, or the CISO.' });
    }
    if (wingTeamId) {
      const teamRow = db.prepare('SELECT id, name FROM response_teams WHERE id = ? AND is_active = 1').get(wingTeamId) as
        | { id: string; name: string }
        | undefined;
      if (!teamRow) return res.status(400).json({ error: 'Selected wing does not exist or is inactive.' });
      db.prepare('UPDATE incidents SET owner_id = ?, wing_team_id = ?, owner_team = ? WHERE id = ?').run(
        caseLeadId,
        teamRow.id,
        teamRow.name,
        req.params.id
      );
    } else {
      db.prepare('UPDATE incidents SET owner_id = ? WHERE id = ?').run(caseLeadId, req.params.id);
    }
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'case_lead_updated',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: `Set Case Lead to ${caseLeadId}: ${reason}`,
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true });
  });

  // 5. Threat Intel & Simulated External Connectors (FR-28, FR-29, EI-01..EI-08)
  router.post('/incidents/:id/threat-intel', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'threat_intel_lookup')) {
      return res.status(403).json({ error: 'Not authorized to query Threat Intelligence.' });
    }

    const parsed = threatIntelSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid indicator.' });

    const { indicator, indicatorType } = parsed.data;
    if (indicatorType === 'ip' && !RX.ipv4.test(indicator)) {
      return res.status(400).json({ error: 'Enter a valid IPv4 indicator.' });
    }
    if (indicatorType === 'domain' && !RX.domain.test(indicator)) {
      return res.status(400).json({ error: 'Enter a valid domain indicator.' });
    }
    if (indicatorType === 'url' && !validateSafeHttpUrl(indicator)) {
      return res.status(400).json({ error: 'Enter a valid http:// or https:// URL indicator.' });
    }
    if (indicatorType === 'sha256' && !RX.sha256.test(indicator)) {
      return res.status(400).json({ error: 'Enter a valid 64-character SHA-256 hash.' });
    }

    const tiConn = db.prepare("SELECT enabled, status FROM connectors WHERE name = 'threat_intel'").get() as
      | { enabled: number; status: string }
      | undefined;
    if (!tiConn || tiConn.enabled === 0 || tiConn.status === 'unavailable') {
      return res.status(503).json({
        error: 'Threat Intelligence connector is currently unavailable. Investigation can continue without it.',
      });
    }

    // Deterministic synthetic reputation assessment (ONLY indicator sent; zero incident PII)
    const lower = indicator.toLowerCase();
    let reputation: 'malicious' | 'suspicious' | 'clean' | 'unknown' = 'unknown';
    let category = 'Uncategorized Indicator';
    if (lower.includes('verify') || lower.includes('198.51.100') || lower.includes('deadbeef')) {
      reputation = 'malicious';
      category = 'Credential Phishing / Command & Control';
    } else if (lower.includes('stage') || lower.includes('203.0.113')) {
      reputation = 'suspicious';
      category = 'Anomalous Scanning Source';
    } else if (lower.includes('indusgrid') || lower.includes('cloudflare') || lower.includes('google')) {
      reputation = 'clean';
      category = 'Known Benign Infrastructure';
    }

    const now = new Date().toISOString();
    const lookup = {
      id: crypto.randomUUID(),
      indicator,
      indicatorType,
      reputation,
      category,
      source: 'Simulated ThreatIntel Feed (Context Only)',
      retrievedAt: now,
    };

    db.prepare(
      'INSERT INTO threat_lookups (id, incident_id, indicator, indicator_type, reputation, category, source, retrieved_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(lookup.id, req.params.id, indicator, indicatorType, reputation, category, lookup.source, now);
    const feedConf = reputation === 'malicious' ? 92 : reputation === 'suspicious' ? 74 : reputation === 'clean' ? 95 : 50;
    const feedSev: SeverityLevel = reputation === 'malicious' ? 'high' : reputation === 'suspicious' ? 'medium' : 'low';
    db.prepare(
      'INSERT INTO threat_feed_events (id, incident_id, indicator, indicator_type, reputation, confidence, severity, category, source, observed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(crypto.randomUUID(), req.params.id, indicator, indicatorType, reputation, feedConf, feedSev, category, lookup.source, now);
    db.prepare("UPDATE connectors SET last_seen_at = ? WHERE name = 'threat_intel'").run(now);

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'threat_intel_queried',
      targetType: 'incident',
      targetId: req.params.id,
      outcome: 'success',
      reason: `Indicator=${indicatorType}:${indicator.slice(0, 64)} (no PII sent)`,
      ipHash: getClientIpHash(req),
    });

    return res.json({ lookup });
  });

  // Inbound signed webhook endpoint (/api/v1/ingest/:connector)
  router.post('/v1/ingest/:connector', (req, res) => {
    const connector = req.params.connector;
    if (!['siem', 'firewall', 'email-gateway', 'backup'].includes(connector)) {
      return res.status(404).json({ error: 'Unknown connector.' });
    }
    const rl = checkRateLimit(`ingest:${connector}:${getClientIpHash(req)}`, 30, 60_000);
    if (!rl.allowed) return res.status(429).json({ error: 'Connector rate limit exceeded.' });

    const signature = String(req.headers['x-signature'] ?? '');
    const timestampHeader = String(req.headers['x-timestamp'] ?? '');
    const rawBody = (req as express.Request & { rawBody?: string }).rawBody ?? JSON.stringify(req.body ?? {});
    if (Buffer.byteLength(rawBody, 'utf8') > 65536) {
      return res.status(413).json({ error: 'Payload exceeds 64 KB limit.' });
    }

    const tsMs = new Date(timestampHeader).getTime();
    if (!timestampHeader || Number.isNaN(tsMs) || Math.abs(Date.now() - tsMs) > 5 * 60_000) {
      appendAuditLog({
        actorId: null,
        actorType: 'external',
        action: 'rejected_external_message',
        targetType: 'connector',
        targetId: connector,
        outcome: 'denied',
        reason: 'Missing or expired timestamp (replay protection).',
      });
      return res.status(401).json({ error: 'Invalid or stale timestamp.' });
    }

    const dbConnName = connector === 'email-gateway' ? 'email_gateway' : connector === 'backup' ? 'backup_recovery' : connector;
    const connRow = db.prepare('SELECT enabled, secret_hash FROM connectors WHERE name = ?').get(dbConnName) as
      | { enabled: number; secret_hash: string }
      | undefined;

    if (!connRow || connRow.enabled === 0) {
      return res.status(503).json({ error: 'Connector is disabled.' });
    }

    const expectedSig = hmacSha256Hex(`${timestampHeader}.${rawBody}`, connRow.secret_hash);
    if (!signature || !constantTimeEqual(signature, expectedSig)) {
      appendAuditLog({
        actorId: null,
        actorType: 'external',
        action: 'rejected_external_message',
        targetType: 'connector',
        targetId: connector,
        outcome: 'denied',
        reason: 'Invalid HMAC signature.',
      });
      return res.status(401).json({ error: 'Invalid connector signature.' });
    }

    const now = new Date().toISOString();
    const title = String(req.body?.title ?? `Simulated ${connector.toUpperCase()} Alert`).slice(0, 120);
    const affectedAsset = String(req.body?.affectedAsset ?? 'grid-edge-01').slice(0, 100);
    const incId = crypto.randomUUID();
    const displayId = nextIncidentDisplayId();
    const analystRow = db.prepare("SELECT user_id FROM user_roles WHERE role = 'security_analyst' LIMIT 1").get() as { user_id: string };
    const srcType: SourceType = connector === 'firewall' ? 'firewall' : connector === 'email-gateway' ? 'email_gateway' : 'siem';

    const idempotencyKey = `ingest-${connector}-${sha256Hex(`${timestampHeader}.${rawBody}`).slice(0, 24)}`;
    const existingDup = db
      .prepare('SELECT display_id as displayId FROM incidents WHERE idempotency_key = ?')
      .get(idempotencyKey) as { displayId: string } | undefined;
    if (existingDup) {
      appendAuditLog({
        actorId: null,
        actorType: 'external',
        action: 'rejected_external_message',
        targetType: 'connector',
        targetId: connector,
        outcome: 'denied',
        reason: 'Duplicate webhook event rejected (replay protection).',
      });
      return res.status(409).json({ error: 'Duplicate webhook event ignored.', displayId: existingDup.displayId });
    }

    db.prepare(
      `INSERT INTO incidents (
        id, display_id, title, description, category, severity, suggested_severity, status,
        affected_asset, discovery_time, source_type, external_ref, source_timestamp, reporter_id,
        triage_due_at, idempotency_key, row_version, created_at
      ) VALUES (?, ?, ?, ?, 'unauthorized_access', NULL, 'high', 'reported', ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`
    ).run(
      incId,
      displayId,
      title,
      String(req.body?.description ?? 'System-generated security event received through signed connector interface.').slice(0, 4000),
      affectedAsset,
      now,
      srcType,
      String(req.body?.externalRef ?? `${connector.toUpperCase()}-${Date.now()}`).slice(0, 80),
      timestampHeader,
      analystRow.user_id,
      computeTriageDueAt('high', 60, 240),
      idempotencyKey,
      now
    );

    db.prepare('UPDATE connectors SET last_seen_at = ? WHERE name = ?').run(now, dbConnName);
    appendAuditLog({
      actorId: null,
      actorType: 'external',
      action: 'external_alert_ingested',
      targetType: 'incident',
      targetId: incId,
      outcome: 'success',
      reason: `Source=${connector}`,
    });

    defaultRealtimeHub.broadcastThreatUpdate({
      reason: 'external_alert',
      displayId,
      status: 'reported',
      severity: 'high',
    });

    return res.status(201).json({ received: true, displayId });
  });

  router.get('/connectors', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'connectors_manage') && !ctx.roles.includes('security_analyst') && !ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Not authorized to view connector status.' });
    }
    const rows = db.prepare('SELECT name, label, direction, enabled, last_seen_at as lastSeenAt, status, simulated FROM connectors').all();
    return res.json({
      connectors: rows.map((r: Record<string, unknown>) => ({
        ...r,
        enabled: Number(r.enabled) === 1,
        simulated: Number(r.simulated) === 1,
      })),
    });
  });

  router.patch('/connectors/:name', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'connectors_manage') && !ctx.roles.includes('system_admin')) {
      return res.status(403).json({ error: 'Not authorized to modify connector switches.' });
    }
    if (getPolicyValue<boolean>('gov_dual_control_enforced', true)) {
      return res.status(409).json({
        code: 'APPROVAL_REQUIRED',
        error: 'Dual control is enforced. Submit a "toggle_connector" Admin Action Request for CISO approval in Access Governance.',
      });
    }
    const enabled = req.body?.enabled;
    const status = req.body?.status;
    if (typeof enabled === 'boolean') {
      db.prepare('UPDATE connectors SET enabled = ? WHERE name = ?').run(enabled ? 1 : 0, req.params.name);
    }
    if (status === 'ok' || status === 'unavailable') {
      db.prepare('UPDATE connectors SET status = ? WHERE name = ?').run(status, req.params.name);
    }
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'connector_updated',
      targetType: 'connector',
      targetId: req.params.name,
      outcome: 'success',
      reason: `enabled=${String(enabled)}, status=${String(status)}`,
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true });
  });

  router.post('/connectors/:name/simulate-alert', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'connectors_manage') && !ctx.roles.includes('security_analyst')) {
      return res.status(403).json({ error: 'Not authorized to trigger simulated connector events.' });
    }
    const conn = db.prepare('SELECT enabled, status FROM connectors WHERE name = ?').get(req.params.name) as
      | { enabled: number; status: string }
      | undefined;
    if (!conn || conn.enabled === 0 || conn.status === 'unavailable') {
      return res.status(503).json({ error: 'Connector is switched off or marked unavailable.' });
    }

    const now = new Date().toISOString();
    const incId = crypto.randomUUID();
    const displayId = nextIncidentDisplayId();
    const analystRow = db.prepare("SELECT user_id FROM user_roles WHERE role = 'security_analyst' LIMIT 1").get() as { user_id: string };
    const srcMap: Record<string, SourceType> = {
      siem: 'siem',
      firewall: 'firewall',
      email_gateway: 'email_gateway',
    };
    const srcType = srcMap[req.params.name] ?? 'siem';

    db.prepare(
      `INSERT INTO incidents (
        id, display_id, title, description, category, severity, suggested_severity, status,
        affected_asset, discovery_time, source_type, external_ref, source_timestamp, reporter_id,
        triage_due_at, idempotency_key, row_version, created_at
      ) VALUES (?, ?, ?, ?, 'unauthorized_access', NULL, 'high', 'reported', ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`
    ).run(
      incId,
      displayId,
      `SIMULATED ${req.params.name.toUpperCase()} Alert: Anomalous outbound session burst`,
      'Synthetic event ingested from simulated connector test panel to verify intake validation, triage SLA timer, and audit logging.',
      `sim-${req.params.name}-node-01`,
      now,
      srcType,
      `SIM-${req.params.name.toUpperCase()}-${Date.now().toString().slice(-6)}`,
      now,
      analystRow.user_id,
      computeTriageDueAt('high', 60, 240),
      `sim-btn-${crypto.randomUUID()}`,
      now
    );

    db.prepare('INSERT INTO incident_status_history (id, incident_id, from_status, to_status, actor_id, reason, at) VALUES (?, ?, NULL, ?, ?, ?, ?)').run(
      crypto.randomUUID(),
      incId,
      'reported',
      analystRow.user_id,
      `Simulated ${req.params.name} feed event ingested.`,
      now
    );
    db.prepare('UPDATE connectors SET last_seen_at = ? WHERE name = ?').run(now, req.params.name);

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'external',
      action: 'simulated_connector_event',
      targetType: 'incident',
      targetId: incId,
      outcome: 'success',
      reason: `Simulated alert from ${req.params.name} -> ${displayId}`,
      ipHash: getClientIpHash(req),
    });

    defaultRealtimeHub.broadcastThreatUpdate({
      reason: 'external_alert',
      displayId,
      status: 'reported',
      severity: 'high',
    });

    return res.status(201).json({ id: incId, displayId });
  });

  // 6. Notifications
  router.get('/notifications', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const rows = db
      .prepare(
        `SELECT n.id, n.incident_id as incidentId, i.display_id as incidentDisplayId,
                n.event, n.message, n.channel, n.status, n.attempts, n.last_error_safe as lastErrorSafe,
                n.read_at as readAt, n.created_at as createdAt
         FROM notifications n
         LEFT JOIN incidents i ON n.incident_id = i.id
         WHERE n.recipient_id = ?
         ORDER BY n.created_at DESC LIMIT 40`
      )
      .all(ctx.userId);
    return res.json({ notifications: rows });
  });

  router.post('/notifications/:id/read', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    db.prepare('UPDATE notifications SET read_at = ? WHERE id = ? AND recipient_id = ?').run(
      new Date().toISOString(),
      req.params.id,
      ctx.userId
    );
    return res.json({ ok: true });
  });

  router.post('/notifications/:id/retry', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const notif = db.prepare('SELECT * FROM notifications WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!notif) return res.status(404).json({ error: 'Notification not found.' });
    if (String(notif.recipient_id) !== ctx.userId && !ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Not authorized to retry this notification.' });
    }
    const altChannel = req.body?.channel === 'in_app' ? 'in_app' : String(notif.channel);
    db.prepare("UPDATE notifications SET status = 'retried', channel = ?, attempts = attempts + 1, last_error_safe = NULL WHERE id = ?").run(
      altChannel,
      req.params.id
    );
    return res.json({ ok: true, status: 'retried' });
  });

  // Live Server-Sent Events stream for real-time dashboard & graph updates
  router.get('/events/stream', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    defaultRealtimeHub.attach(req, res, ctx.userId, ctx.roles);
  });

  // 7. Role-tailored Dashboards, Audit & Reports
  router.get('/dashboard', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;

    const roles = ctx.roles;
    const isSysAdminOnly = roles.length === 1 && roles[0] === 'system_admin';
    if (isSysAdminOnly) {
      const totalUsers = (db.prepare('SELECT COUNT(*) as c FROM users').get() as { c: number }).c;
      const activeUsers = (db.prepare('SELECT COUNT(*) as c FROM users WHERE is_active = 1').get() as { c: number }).c;
      const pendingExternal = (db.prepare("SELECT COUNT(*) as c FROM users u JOIN user_roles ur ON u.id = ur.user_id WHERE ur.role = 'external_reporter' AND u.is_verified_external = 0").get() as { c: number }).c;
      const openTickets = (db.prepare("SELECT COUNT(*) as c FROM handoff_tickets WHERE status != 'resolved'").get() as { c: number }).c;
      return res.json({
        roleScope: 'system_admin',
        kpis: { totalUsers, activeUsers, pendingExternal, openTickets },
        updatedAt: new Date().toISOString(),
        note: 'System Administrator view excludes all incident content and audit entries by policy.',
      });
    }

    const isReporterOnlyDash =
      (roles.includes('employee') || roles.includes('external_reporter')) &&
      !roles.some((r) => ['security_analyst', 'incident_response', 'security_manager', 'auditor', 'it_admin', 'executive'].includes(r));
    if (isReporterOnlyDash) {
      const ownRows = db
        .prepare('SELECT id, status, reporter_id FROM incidents WHERE reporter_id = ?')
        .all(ctx.userId) as Array<{ id: string; status: string; reporter_id: string }>;
      const ownOpen = ownRows.filter((i) => !['closed', 'rejected'].includes(String(i.status))).length;
      const ownResolved = ownRows.filter((i) => String(i.status) === 'resolved').length;
      const ownClosed = ownRows.filter((i) => String(i.status) === 'closed').length;
      return res.json({
        roleScope: roles.includes('external_reporter') ? 'external_reporter' : 'employee',
        updatedAt: new Date().toISOString(),
        kpis: {
          totalVisible: ownRows.length,
          openCount: ownOpen,
          resolvedCount: ownResolved,
          closedCount: ownClosed,
          criticalHighOpen: 0,
          overdueTriage: 0,
          pendingApprovals: 0,
          unackEscalations: 0,
          overdueReviews: 0,
          regulatedReferrals: 0,
        },
        byCategory: [],
        bySeverity: [],
        byStatus: [],
        trendDays: [],
        timeline: [],
        responders: [],
      });
    }

    const allIncidents = db
      .prepare('SELECT id, display_id, title, category, severity, status, source_type, reporter_id, owner_id, triage_due_at, triaged_at, closed_at, involves_regulated_data, legal_impact, created_at FROM incidents')
      .all() as Array<Record<string, unknown>>;

    const resolvedHistoryRows = db
      .prepare("SELECT incident_id, MAX(at) as resolved_at FROM incident_status_history WHERE to_status = 'resolved' GROUP BY incident_id")
      .all() as Array<{ incident_id: string; resolved_at: string }>;
    const resolvedAtByIncident = new Map<string, string>();
    for (const row of resolvedHistoryRows) {
      if (row.incident_id && row.resolved_at) {
        resolvedAtByIncident.set(String(row.incident_id), String(row.resolved_at));
      }
    }

    const nowMs = Date.now();
    const visible = allIncidents.filter((i) => canUserAccessIncident(ctx, i));
    const openIncidents = visible.filter((i) => !['closed', 'rejected'].includes(String(i.status)));
    const criticalHighOpen = openIncidents.filter((i) => i.severity === 'critical' || i.severity === 'high').length;
    const overdueTriage = openIncidents.filter(
      (i) => (i.status === 'reported' || i.status === 'triage') && new Date(String(i.triage_due_at)).getTime() < nowMs
    ).length;

    const pendingApprovals = (db.prepare("SELECT COUNT(*) as c FROM response_actions WHERE approval_status = 'pending'").get() as { c: number }).c;
    const unackEscalations = (db.prepare('SELECT COUNT(*) as c FROM escalations WHERE acknowledged_at IS NULL').get() as { c: number }).c;
    const overdueReviews = (db.prepare('SELECT COUNT(*) as c FROM post_incident_reviews WHERE completed_at IS NULL AND due_at < ?').get(new Date().toISOString()) as { c: number }).c;

    // Aggregated charts for Executive / Manager / Analyst
    const byCategoryMap = new Map<string, number>();
    const bySeverityMap = new Map<string, number>();
    const byStatusMap = new Map<IncidentStatus, number>();

    const sourceList = roles.includes('executive') ? allIncidents : visible;
    for (const item of sourceList) {
      const cat = CATEGORY_LABELS[String(item.category) as IncidentCategory] ?? String(item.category);
      byCategoryMap.set(cat, (byCategoryMap.get(cat) ?? 0) + 1);
      const sev = String(item.severity ?? 'unassigned');
      bySeverityMap.set(sev, (bySeverityMap.get(sev) ?? 0) + 1);
      const stKey = String(item.status) as IncidentStatus;
      byStatusMap.set(stKey, (byStatusMap.get(stKey) ?? 0) + 1);
    }

    const STATUS_ORDER: IncidentStatus[] = [
      'reported',
      'triage',
      'assigned',
      'investigating',
      'contained',
      'resolved',
      'closed',
      'rejected',
    ];
    const byCategory = Array.from(byCategoryMap.entries())
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([name, count]) => ({ name, count }));
    const bySeverity = Array.from(bySeverityMap.entries()).map(([name, count]) => ({ name, count }));
    const byStatus = STATUS_ORDER
      .filter((st) => st !== 'rejected' || (byStatusMap.get('rejected') ?? 0) > 0)
      .map((st) => ({
        key: st,
        name: STATUS_LABELS[st] ?? st,
        count: byStatusMap.get(st) ?? 0,
      }));

    // 7-day trend (preserved for backwards compatibility)
    const trendDays: Array<{ day: string; count: number }> = [];
    for (let d = 6; d >= 0; d--) {
      const dayDate = new Date(nowMs - d * 86400_000);
      const isoDay = dayDate.toISOString().slice(0, 10);
      const count = sourceList.filter((i) => String(i.created_at).slice(0, 10) === isoDay).length;
      trendDays.push({ day: isoDay.slice(5), count });
    }

    // 90-day incident frequency timeline (strictly derived from RBAC-scoped sourceList)
    const createdBuckets = new Map<
      string,
      { total: number; critical: number; high: number; medium: number; low: number; unassigned: number; resolved: number; closed: number }
    >();
    const makeEmptyBucket = () => ({
      total: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      unassigned: 0,
      resolved: 0,
      closed: 0,
    });

    let latestMs = nowMs;
    for (const item of sourceList) {
      const createdIso = String(item.created_at).slice(0, 10);
      const parsedCreated = Date.parse(`${createdIso}T00:00:00Z`);
      if (!Number.isNaN(parsedCreated) && parsedCreated > latestMs) {
        latestMs = parsedCreated;
      }
      const bucket = createdBuckets.get(createdIso) ?? makeEmptyBucket();
      bucket.total += 1;
      const sev = item.severity ? String(item.severity) : 'unassigned';
      if (sev === 'critical') bucket.critical += 1;
      else if (sev === 'high') bucket.high += 1;
      else if (sev === 'medium') bucket.medium += 1;
      else if (sev === 'low') bucket.low += 1;
      else bucket.unassigned += 1;
      createdBuckets.set(createdIso, bucket);

      const resolvedIsoRaw = resolvedAtByIncident.get(String(item.id));
      if (resolvedIsoRaw && ['resolved', 'closed'].includes(String(item.status))) {
        const resolvedIso = resolvedIsoRaw.slice(0, 10);
        const parsedRes = Date.parse(`${resolvedIso}T00:00:00Z`);
        if (!Number.isNaN(parsedRes) && parsedRes > latestMs) {
          latestMs = parsedRes;
        }
        const resolvedBucket = createdBuckets.get(resolvedIso) ?? makeEmptyBucket();
        resolvedBucket.resolved += 1;
        createdBuckets.set(resolvedIso, resolvedBucket);
      }

      if (item.closed_at) {
        const closedIso = String(item.closed_at).slice(0, 10);
        const closedBucket = createdBuckets.get(closedIso) ?? makeEmptyBucket();
        closedBucket.closed += 1;
        createdBuckets.set(closedIso, closedBucket);
      }
    }

    const monthFmt = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' });
    const timeline: Array<{
      date: string;
      label: string;
      total: number;
      critical: number;
      high: number;
      medium: number;
      low: number;
      unassigned: number;
      resolved: number;
      closed: number;
    }> = [];
    for (let d = 89; d >= 0; d--) {
      const dayDate = new Date(latestMs - d * 86400_000);
      const isoDay = dayDate.toISOString().slice(0, 10);
      const b = createdBuckets.get(isoDay);
      timeline.push({
        date: isoDay,
        label: monthFmt.format(dayDate),
        total: b?.total ?? 0,
        critical: b?.critical ?? 0,
        high: b?.high ?? 0,
        medium: b?.medium ?? 0,
        low: b?.low ?? 0,
        unassigned: b?.unassigned ?? 0,
        resolved: b?.resolved ?? 0,
        closed: b?.closed ?? 0,
      });
    }

    const resolvedCount = sourceList.filter((i) => String(i.status) === 'resolved').length;
    const closedCount = sourceList.filter((i) => String(i.status) === 'closed').length;
    const regulatedReferrals = sourceList.filter((i) => Number(i.involves_regulated_data) === 1 || Number(i.legal_impact) === 1).length;
    const responders = db
      .prepare(
        `SELECT u.id, u.full_name as fullName, u.department
         FROM users u JOIN user_roles ur ON u.id = ur.user_id
         WHERE ur.role = 'incident_response' AND u.is_active = 1`
      )
      .all();

    return res.json({
      roleScope: roles[0],
      updatedAt: new Date().toISOString(),
      kpis: {
        totalVisible: sourceList.length,
        openCount: roles.includes('executive')
          ? allIncidents.filter((i) => !['closed', 'rejected'].includes(String(i.status))).length
          : openIncidents.length,
        resolvedCount,
        closedCount,
        criticalHighOpen: roles.includes('executive')
          ? allIncidents.filter((i) => !['closed', 'rejected'].includes(String(i.status)) && (i.severity === 'critical' || i.severity === 'high')).length
          : criticalHighOpen,
        overdueTriage,
        pendingApprovals,
        unackEscalations,
        overdueReviews,
        regulatedReferrals,
      },
      charts: { byCategory, bySeverity, byStatus, trendDays, timeline },
      responders,
    });
  });

  const THREAT_FEED_READ_ROLES: RoleName[] = [
    'security_analyst',
    'incident_response',
    'security_manager',
    'it_admin',
    'executive',
    'auditor',
  ];
  const THREAT_FEED_SIMULATE_ROLES: RoleName[] = [
    'security_analyst',
    'incident_response',
    'security_manager',
    'it_admin',
  ];

  const SIMULATED_IOC_POOL: Array<{
    indicator: string;
    indicatorType: IndicatorType;
    reputation: IndicatorReputation;
    confidence: number;
    severity: SeverityLevel;
    category: string;
    source: string;
  }> = [
    {
      indicator: '198.51.100.119',
      indicatorType: 'ip',
      reputation: 'malicious',
      confidence: 95,
      severity: 'critical',
      category: 'Command & Control Beacon',
      source: 'Simulated ThreatIntel Stream · Edge-Sensors',
    },
    {
      indicator: 'auth-sso-sync.example',
      indicatorType: 'domain',
      reputation: 'malicious',
      confidence: 93,
      severity: 'critical',
      category: 'Credential Harvesting Lookalike Domain',
      source: 'Simulated ThreatIntel Stream · PhishTank-Demo',
    },
    {
      indicator: '203.0.113.204',
      indicatorType: 'ip',
      reputation: 'suspicious',
      confidence: 76,
      severity: 'high',
      category: 'OT/SCADA Modbus Port Sweep',
      source: 'Simulated ThreatIntel Stream · OT-DMZ-Watch',
    },
    {
      indicator: 'https://update-pkg-mirror.example/win64/svchost-shim.exe',
      indicatorType: 'url',
      reputation: 'malicious',
      confidence: 91,
      severity: 'high',
      category: 'Malicious Dropper Distribution URL',
      source: 'Simulated ThreatIntel Stream · WebProxy-Feed',
    },
    {
      indicator: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
      indicatorType: 'sha256',
      reputation: 'malicious',
      confidence: 97,
      severity: 'critical',
      category: 'Ransomware Encryptor Pre-Stage Binary',
      source: 'Simulated ThreatIntel Stream · Sandbox-Detonation',
    },
    {
      indicator: '192.0.2.88',
      indicatorType: 'ip',
      reputation: 'suspicious',
      confidence: 71,
      severity: 'medium',
      category: 'Anomalous Tor Exit Authentication Attempt',
      source: 'Simulated ThreatIntel Stream · IAM-Anomaly',
    },
    {
      indicator: 'dns-exfil-relay.example',
      indicatorType: 'domain',
      reputation: 'suspicious',
      confidence: 81,
      severity: 'high',
      category: 'High-Entropy DNS Tunneling Endpoint',
      source: 'Simulated ThreatIntel Stream · DNS-Sinkhole',
    },
    {
      indicator: '8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4',
      indicatorType: 'sha256',
      reputation: 'clean',
      confidence: 98,
      severity: 'low',
      category: 'Signed OS Patch Manifest (Verified)',
      source: 'Simulated ThreatIntel Stream · Allowlist-Sync',
    },
    {
      indicator: 'https://vpn-portal-reset.example/api/token',
      indicatorType: 'url',
      reputation: 'malicious',
      confidence: 90,
      severity: 'high',
      category: 'MFA Fatigue Proxy Endpoint',
      source: 'Simulated ThreatIntel Stream · Sector-ISAC-Demo',
    },
    {
      indicator: '198.51.100.231',
      indicatorType: 'ip',
      reputation: 'suspicious',
      confidence: 69,
      severity: 'medium',
      category: 'Automated API Endpoint Enumeration',
      source: 'Simulated ThreatIntel Stream · WAF-Telemetry',
    },
  ];

  router.get('/threat-feed', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;

    if (!ctx.roles.some((r) => THREAT_FEED_READ_ROLES.includes(r))) {
      return res.status(403).json({ error: 'Your role cannot access the threat intelligence feed.' });
    }

    const tiConn = db.prepare("SELECT enabled, status, last_seen_at FROM connectors WHERE name = 'threat_intel'").get() as
      | { enabled: number; status: string; last_seen_at: string | null }
      | undefined;
    const connectorAvailable = Boolean(tiConn && tiConn.enabled === 1 && tiConn.status !== 'unavailable');

    const repFilter = typeof req.query.reputation === 'string' ? req.query.reputation : 'all';
    const typeFilter = typeof req.query.indicatorType === 'string' ? req.query.indicatorType : 'all';
    const rawLimit = Number(req.query.limit ?? 15);
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(rawLimit), 1), 50) : 15;

    const whereParts: string[] = [];
    const params: (string | number)[] = [];
    if (['malicious', 'suspicious', 'clean', 'unknown'].includes(repFilter)) {
      whereParts.push('t.reputation = ?');
      params.push(repFilter);
    }
    if (['ip', 'domain', 'url', 'sha256'].includes(typeFilter)) {
      whereParts.push('t.indicator_type = ?');
      params.push(typeFilter);
    }
    const whereSql = whereParts.length > 0 ? `WHERE ${whereParts.join(' AND ')}` : '';

    const rows = db
      .prepare(
        `SELECT t.id, t.incident_id, t.indicator, t.indicator_type, t.reputation, t.confidence,
                t.severity, t.category, t.source, t.observed_at,
                i.id as inc_id, i.display_id as inc_display_id, i.reporter_id, i.owner_id
         FROM threat_feed_events t
         LEFT JOIN incidents i ON t.incident_id = i.id
         ${whereSql}
         ORDER BY t.observed_at DESC
         LIMIT ?`
      )
      .all(...params, limit) as unknown as Array<{
      id: string;
      incident_id: string | null;
      indicator: string;
      indicator_type: IndicatorType;
      reputation: IndicatorReputation;
      confidence: number;
      severity: SeverityLevel;
      category: string;
      source: string;
      observed_at: string;
      inc_id: string | null;
      inc_display_id: string | null;
      reporter_id: string | null;
      owner_id: string | null;
    }>;

    const items: ThreatFeedItem[] = rows.map((row) => {
      const canLinkIncident = Boolean(
        row.incident_id &&
          row.inc_id &&
          canUserAccessIncident(ctx, {
            id: row.inc_id,
            reporter_id: row.reporter_id,
            owner_id: row.owner_id,
          })
      );
      return {
        id: row.id,
        indicator: row.indicator,
        indicatorType: row.indicator_type,
        reputation: row.reputation,
        confidence: Number(row.confidence),
        severity: row.severity,
        category: row.category,
        source: row.source,
        observedAt: row.observed_at,
        incidentId: canLinkIncident ? row.incident_id : null,
        incidentDisplayId: canLinkIncident ? row.inc_display_id : null,
        simulated: true,
      };
    });

    const statsRows = db
      .prepare(
        `SELECT reputation, COUNT(*) as c
         FROM (SELECT reputation FROM threat_feed_events ORDER BY observed_at DESC LIMIT 50)
         GROUP BY reputation`
      )
      .all() as unknown as Array<{ reputation: string; c: number }>;
    const countsByRep = new Map(statsRows.map((r) => [r.reputation, Number(r.c)]));
    const malicious = countsByRep.get('malicious') ?? 0;
    const suspicious = countsByRep.get('suspicious') ?? 0;
    const clean = countsByRep.get('clean') ?? 0;
    const total = malicious + suspicious + clean + (countsByRep.get('unknown') ?? 0);

    return res.json({
      items,
      connectorAvailable,
      simulated: true,
      lastUpdatedAt: tiConn?.last_seen_at ?? new Date().toISOString(),
      stats: { total, malicious, suspicious, clean },
    });
  });

  const simulateThreatFeedBodySchema = z.object({
    mode: z.enum(['manual', 'stream']).optional(),
  });

  router.post('/threat-feed/simulate', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;

    if (!ctx.roles.some((r) => THREAT_FEED_SIMULATE_ROLES.includes(r))) {
      return res.status(403).json({ error: 'Your role cannot emit simulated threat intelligence events.' });
    }

    const parsed = simulateThreatFeedBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid simulation request.' });
    }
    const mode = parsed.data.mode ?? 'manual';

    const rl = checkRateLimit(`threat-feed-sim:${ctx.userId}`, 30, 60_000);
    if (!rl.allowed) {
      return res.status(429).json({ error: 'Simulation rate limit reached. Please wait a moment.' });
    }

    const tiConn = db.prepare("SELECT enabled, status FROM connectors WHERE name = 'threat_intel'").get() as
      | { enabled: number; status: string }
      | undefined;
    if (!tiConn || tiConn.enabled === 0 || tiConn.status === 'unavailable') {
      return res.status(503).json({
        error: 'Threat Intelligence connector is unavailable. Re-enable it in Administration to resume simulated stream events.',
      });
    }

    const latestRow = db
      .prepare('SELECT indicator FROM threat_feed_events ORDER BY observed_at DESC LIMIT 1')
      .get() as { indicator: string } | undefined;
    const candidates = SIMULATED_IOC_POOL.filter((item) => item.indicator !== latestRow?.indicator);
    const chosen = candidates[crypto.randomInt(0, candidates.length)] ?? SIMULATED_IOC_POOL[0];

    let linkedIncident: { id: string; display_id: string } | null = null;
    if (chosen.reputation !== 'clean' && crypto.randomInt(0, 100) < 40) {
      const openRows = db
        .prepare(
          `SELECT id, display_id, reporter_id, owner_id
           FROM incidents
           WHERE status NOT IN ('closed', 'rejected')
           ORDER BY created_at DESC
           LIMIT 10`
        )
        .all() as unknown as Array<{
        id: string;
        display_id: string;
        reporter_id: string;
        owner_id: string | null;
      }>;
      const accessible = openRows.filter((r) => canUserAccessIncident(ctx, r));
      if (accessible.length > 0) {
        const pick = accessible[crypto.randomInt(0, accessible.length)];
        linkedIncident = { id: pick.id, display_id: pick.display_id };
      }
    }

    const now = new Date().toISOString();
    const id = crypto.randomUUID();
    db.prepare(
      `INSERT INTO threat_feed_events (id, incident_id, indicator, indicator_type, reputation, confidence, severity, category, source, observed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      linkedIncident?.id ?? null,
      chosen.indicator,
      chosen.indicatorType,
      chosen.reputation,
      chosen.confidence,
      chosen.severity,
      chosen.category,
      chosen.source,
      now
    );

    db.prepare(
      `DELETE FROM threat_feed_events
       WHERE id NOT IN (SELECT id FROM threat_feed_events ORDER BY observed_at DESC LIMIT 80)`
    ).run();
    db.prepare("UPDATE connectors SET last_seen_at = ? WHERE name = 'threat_intel'").run(now);

    if (mode === 'manual') {
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'threat_feed_simulated',
        targetType: 'threat_feed',
        targetId: id,
        outcome: 'success',
        reason: `Simulated IoC emitted (${chosen.indicatorType}:${chosen.indicator.slice(0, 48)})`,
        ipHash: getClientIpHash(req),
      });
    }

    const item: ThreatFeedItem = {
      id,
      indicator: chosen.indicator,
      indicatorType: chosen.indicatorType,
      reputation: chosen.reputation,
      confidence: chosen.confidence,
      severity: chosen.severity,
      category: chosen.category,
      source: chosen.source,
      observedAt: now,
      incidentId: linkedIncident?.id ?? null,
      incidentDisplayId: linkedIncident?.display_id ?? null,
      simulated: true,
    };

    return res.status(201).json({ item, lastUpdatedAt: now });
  });

  const SIMULATED_VECTOR_POOL: Array<{
    originCity: string;
    originCountry: string;
    originCode: string;
    originLat: number;
    originLon: number;
    targetSite: string;
    targetLat: number;
    targetLon: number;
    attackVector: string;
    category: IncidentCategory;
    severity: SeverityLevel;
    protocol: string;
    eventCount: number;
    blockedRate: number;
    sourceIp: string;
  }> = [
    {
      originCity: 'Seoul',
      originCountry: 'South Korea',
      originCode: 'KR',
      originLat: 37.5665,
      originLon: 126.978,
      targetSite: 'Islamabad Edge Gateway',
      targetLat: 33.6844,
      targetLon: 73.0479,
      attackVector: 'High-Entropy DNS Tunneling Attempt',
      category: 'data_breach',
      severity: 'high',
      protocol: 'DNS / 53',
      eventCount: 318,
      blockedRate: 94,
      sourceIp: '203.0.113.142',
    },
    {
      originCity: 'Toronto',
      originCountry: 'Canada',
      originCode: 'CA',
      originLat: 43.6532,
      originLon: -79.3832,
      targetSite: 'Karachi HQ',
      targetLat: 24.8607,
      targetLon: 67.0011,
      attackVector: 'MFA Fatigue Identity Spray Burst',
      category: 'unauthorized_access',
      severity: 'critical',
      protocol: 'HTTPS / 443',
      eventCount: 194,
      blockedRate: 92,
      sourceIp: '198.51.100.165',
    },
    {
      originCity: 'Dubai',
      originCountry: 'United Arab Emirates',
      originCode: 'AE',
      originLat: 25.2048,
      originLon: 55.2708,
      targetSite: 'Karachi HQ',
      targetLat: 24.8607,
      targetLon: 67.0011,
      attackVector: 'Vendor Billing Spoof Mail Relay',
      category: 'phishing',
      severity: 'high',
      protocol: 'SMTP / 587',
      eventCount: 47,
      blockedRate: 96,
      sourceIp: '192.0.2.211',
    },
    {
      originCity: 'Johannesburg',
      originCountry: 'South Africa',
      originCode: 'ZA',
      originLat: -26.2041,
      originLon: 28.0473,
      targetSite: 'Lahore SCADA Node',
      targetLat: 31.5204,
      targetLon: 74.3587,
      attackVector: 'OPC-UA Gateway Port Scan',
      category: 'other',
      severity: 'medium',
      protocol: 'TCP / 4840',
      eventCount: 52,
      blockedRate: 100,
      sourceIp: '203.0.113.19',
    },
    {
      originCity: 'Paris',
      originCountry: 'France',
      originCode: 'FR',
      originLat: 48.8566,
      originLon: 2.3522,
      targetSite: 'Islamabad Edge Gateway',
      targetLat: 33.6844,
      targetLon: 73.0479,
      attackVector: 'HTTP/2 Rapid-Reset Edge Burst',
      category: 'denial_of_service',
      severity: 'high',
      protocol: 'HTTPS / 443',
      eventCount: 980,
      blockedRate: 98,
      sourceIp: '192.0.2.67',
    },
    {
      originCity: 'Jakarta',
      originCountry: 'Indonesia',
      originCode: 'ID',
      originLat: -6.2088,
      originLon: 106.8456,
      targetSite: 'Lahore SCADA Node',
      targetLat: 31.5204,
      targetLon: 74.3587,
      attackVector: 'Suspicious PowerShell Staging Pull',
      category: 'malware',
      severity: 'critical',
      protocol: 'TLS / 443',
      eventCount: 18,
      blockedRate: 89,
      sourceIp: '198.51.100.209',
    },
  ];

  router.get('/threat-map', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;

    if (!ctx.roles.some((r) => THREAT_FEED_READ_ROLES.includes(r))) {
      return res.status(403).json({ error: 'Your role cannot access the geographical threat map.' });
    }

    const connRows = db
      .prepare("SELECT name, enabled, status, last_seen_at FROM connectors WHERE name IN ('threat_intel', 'siem')")
      .all() as unknown as Array<{ name: string; enabled: number; status: string; last_seen_at: string | null }>;
    const connectorAvailable = connRows.some((c) => c.enabled === 1 && c.status !== 'unavailable');
    const latestConnSeen =
      connRows
        .map((c) => c.last_seen_at)
        .filter((d): d is string => Boolean(d))
        .sort()
        .at(-1) ?? new Date().toISOString();

    const sevFilter = typeof req.query.severity === 'string' ? req.query.severity : 'all';
    const targetFilter = typeof req.query.targetSite === 'string' ? req.query.targetSite : 'all';

    const whereParts: string[] = [];
    const params: (string | number)[] = [];
    if (['critical', 'high', 'medium', 'low'].includes(sevFilter)) {
      whereParts.push('v.severity = ?');
      params.push(sevFilter);
    }
    if (targetFilter && targetFilter !== 'all') {
      whereParts.push('v.target_site = ?');
      params.push(targetFilter);
    }
    const whereSql = whereParts.length > 0 ? `WHERE ${whereParts.join(' AND ')}` : '';

    const rows = db
      .prepare(
        `SELECT v.id, v.incident_id, v.origin_city, v.origin_country, v.origin_code,
                v.origin_lat, v.origin_lon, v.target_site, v.target_lat, v.target_lon,
                v.attack_vector, v.category, v.severity, v.protocol, v.event_count,
                v.blocked_rate, v.source_ip, v.observed_at,
                i.id as inc_id, i.display_id as inc_display_id, i.reporter_id, i.owner_id
         FROM threat_vectors v
         LEFT JOIN incidents i ON v.incident_id = i.id
         ${whereSql}
         ORDER BY v.observed_at DESC
         LIMIT 18`
      )
      .all(...params) as unknown as Array<{
      id: string;
      incident_id: string | null;
      origin_city: string;
      origin_country: string;
      origin_code: string;
      origin_lat: number;
      origin_lon: number;
      target_site: string;
      target_lat: number;
      target_lon: number;
      attack_vector: string;
      category: IncidentCategory;
      severity: SeverityLevel;
      protocol: string;
      event_count: number;
      blocked_rate: number;
      source_ip: string;
      observed_at: string;
      inc_id: string | null;
      inc_display_id: string | null;
      reporter_id: string | null;
      owner_id: string | null;
    }>;

    const vectors: ThreatVectorItem[] = rows.map((row) => {
      const canLinkIncident = Boolean(
        row.incident_id &&
          row.inc_id &&
          canUserAccessIncident(ctx, {
            id: row.inc_id,
            reporter_id: row.reporter_id,
            owner_id: row.owner_id,
          })
      );
      return {
        id: row.id,
        originCity: row.origin_city,
        originCountry: row.origin_country,
        originCode: row.origin_code,
        originLat: Number(row.origin_lat),
        originLon: Number(row.origin_lon),
        targetSite: row.target_site,
        targetLat: Number(row.target_lat),
        targetLon: Number(row.target_lon),
        attackVector: row.attack_vector,
        category: row.category,
        severity: row.severity,
        protocol: row.protocol,
        eventCount: Number(row.event_count),
        blockedRate: Number(row.blocked_rate),
        sourceIp: row.source_ip,
        observedAt: row.observed_at,
        incidentId: canLinkIncident ? row.incident_id : null,
        incidentDisplayId: canLinkIncident ? row.inc_display_id : null,
        simulated: true,
      };
    });

    const countryCounts = new Map<string, number>();
    let blockedEvents = 0;
    for (const v of vectors) {
      blockedEvents += Math.round((v.eventCount * v.blockedRate) / 100);
      countryCounts.set(v.originCountry, (countryCounts.get(v.originCountry) ?? 0) + v.eventCount);
    }
    const topOriginRegion =
      Array.from(countryCounts.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] ?? 'None';

    return res.json({
      vectors,
      connectorAvailable,
      simulated: true,
      lastUpdatedAt: latestConnSeen,
      summary: {
        activeVectors: vectors.length,
        blockedEvents,
        topOriginRegion,
      },
    });
  });

  router.post('/threat-map/simulate', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;

    if (!ctx.roles.some((r) => THREAT_FEED_SIMULATE_ROLES.includes(r))) {
      return res.status(403).json({ error: 'Your role cannot simulate threat map vectors.' });
    }

    const parsed = simulateThreatFeedBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid simulation request.' });
    }
    const mode = parsed.data.mode ?? 'manual';

    const rl = checkRateLimit(`threat-map-sim:${ctx.userId}`, 30, 60_000);
    if (!rl.allowed) {
      return res.status(429).json({ error: 'Simulation rate limit reached. Please wait a moment.' });
    }

    const connRows = db
      .prepare("SELECT name, enabled, status FROM connectors WHERE name IN ('threat_intel', 'siem')")
      .all() as unknown as Array<{ name: string; enabled: number; status: string }>;
    const connectorAvailable = connRows.some((c) => c.enabled === 1 && c.status !== 'unavailable');
    if (!connectorAvailable) {
      return res.status(503).json({
        error: 'Telemetry connectors (SIEM and Threat Intel) are currently unavailable. Re-enable at least one in Administration.',
      });
    }

    const latestRow = db
      .prepare('SELECT origin_city FROM threat_vectors ORDER BY observed_at DESC LIMIT 1')
      .get() as { origin_city: string } | undefined;
    const candidates = SIMULATED_VECTOR_POOL.filter((item) => item.originCity !== latestRow?.origin_city);
    const chosen = candidates[crypto.randomInt(0, candidates.length)] ?? SIMULATED_VECTOR_POOL[0];

    let linkedIncident: { id: string; display_id: string } | null = null;
    if (chosen.severity !== 'low' && crypto.randomInt(0, 100) < 35) {
      const openRows = db
        .prepare(
          `SELECT id, display_id, reporter_id, owner_id
           FROM incidents
           WHERE status NOT IN ('closed', 'rejected')
           ORDER BY created_at DESC
           LIMIT 10`
        )
        .all() as unknown as Array<{
        id: string;
        display_id: string;
        reporter_id: string;
        owner_id: string | null;
      }>;
      const accessible = openRows.filter((r) => canUserAccessIncident(ctx, r));
      if (accessible.length > 0) {
        const pick = accessible[crypto.randomInt(0, accessible.length)];
        linkedIncident = { id: pick.id, display_id: pick.display_id };
      }
    }

    const now = new Date().toISOString();
    const id = crypto.randomUUID();
    db.prepare(
      `INSERT INTO threat_vectors (
         id, incident_id, origin_city, origin_country, origin_code, origin_lat, origin_lon,
         target_site, target_lat, target_lon, attack_vector, category, severity, protocol,
         event_count, blocked_rate, source_ip, observed_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      linkedIncident?.id ?? null,
      chosen.originCity,
      chosen.originCountry,
      chosen.originCode,
      chosen.originLat,
      chosen.originLon,
      chosen.targetSite,
      chosen.targetLat,
      chosen.targetLon,
      chosen.attackVector,
      chosen.category,
      chosen.severity,
      chosen.protocol,
      chosen.eventCount,
      chosen.blockedRate,
      chosen.sourceIp,
      now
    );

    db.prepare(
      `DELETE FROM threat_vectors
       WHERE id NOT IN (SELECT id FROM threat_vectors ORDER BY observed_at DESC LIMIT 40)`
    ).run();

    if (mode === 'manual') {
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'threat_vector_simulated',
        targetType: 'threat_map',
        targetId: id,
        outcome: 'success',
        reason: `Simulated attack vector emitted (${chosen.originCity} -> ${chosen.targetSite})`,
        ipHash: getClientIpHash(req),
      });
    }

    const vector: ThreatVectorItem = {
      id,
      originCity: chosen.originCity,
      originCountry: chosen.originCountry,
      originCode: chosen.originCode,
      originLat: chosen.originLat,
      originLon: chosen.originLon,
      targetSite: chosen.targetSite,
      targetLat: chosen.targetLat,
      targetLon: chosen.targetLon,
      attackVector: chosen.attackVector,
      category: chosen.category,
      severity: chosen.severity,
      protocol: chosen.protocol,
      eventCount: chosen.eventCount,
      blockedRate: chosen.blockedRate,
      sourceIp: chosen.sourceIp,
      observedAt: now,
      incidentId: linkedIncident?.id ?? null,
      incidentDisplayId: linkedIncident?.display_id ?? null,
      simulated: true,
    };

    return res.status(201).json({ vector, lastUpdatedAt: now });
  });

  router.get('/audit', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'audit_trail')) {
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'audit_read_denied',
        targetType: 'audit_log',
        targetId: '*',
        outcome: 'denied',
        ipHash: getClientIpHash(req),
      });
      return res.status(403).json({ error: 'Only Auditor and Security Manager / CISO can view the audit ledger.' });
    }

    const actionFilter = String(req.query.action ?? '').trim().toLowerCase();
    const outcomeFilter = String(req.query.outcome ?? '').trim();

    const rows = db
      .prepare(
        `SELECT a.id, a.at, a.actor_id as actorId, u.full_name as actorName, a.actor_type as actorType,
                a.action, a.target_type as targetType, a.target_id as targetId,
                a.outcome, a.reason, a.prev_hash as prevHash, a.entry_hash as entryHash
         FROM audit_log a LEFT JOIN users u ON a.actor_id = u.id
         ORDER BY a.id DESC LIMIT 200`
      )
      .all() as unknown as AuditEntry[];

    const filtered = rows.filter((r) => {
      if (actionFilter && !r.action.toLowerCase().includes(actionFilter)) return false;
      if (outcomeFilter && r.outcome !== outcomeFilter) return false;
      return true;
    });

    const chainVerification = verifyAuditHashChain();
    return res.json({ entries: filtered, chainVerification });
  });

  router.get('/reports/export', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'reports_export')) {
      return res.status(403).json({ error: 'Not authorized to export incident reports.' });
    }
    if (!requireStepUp(ctx, res)) return;

    const sharingLevel = String(req.query.sharingLevel ?? 'internal_restricted');
    const isExternalShare = sharingLevel !== 'internal_restricted';
    if (isExternalShare && !ctx.roles.includes('security_manager')) {
      return res.status(403).json({
        code: 'BR-25',
        error: 'External export requires Security Manager / CISO approval and a recorded sharing level.',
      });
    }

    const rows = db
      .prepare(
        `SELECT i.id, i.display_id, i.title, i.category, i.severity, i.status, i.affected_asset,
                i.source_type, i.is_confidential, i.reporter_id, i.owner_id, i.created_at,
                rep.full_name as reporter_name, rep.email as reporter_email
         FROM incidents i JOIN users rep ON i.reporter_id = rep.id
         ORDER BY i.created_at DESC`
      )
      .all() as Array<Record<string, unknown>>;

    const header = ['Display ID', 'Title', 'Category', 'Severity', 'Status', 'Affected Asset', 'Source', 'Reporter', 'Created At'].map(csvCell).join(',');
    const lines = [header];
    for (const r of rows) {
      const canSee = canSeeConfidentialReporter(ctx.roles, ctx.userId, {
        isConfidential: Number(r.is_confidential) === 1,
        reporterId: String(r.reporter_id),
        ownerId: r.owner_id ? String(r.owner_id) : null,
      });
      const masked = maskReporter({
        isConfidential: Number(r.is_confidential) === 1,
        canView: canSee,
        fullName: String(r.reporter_name),
        email: String(r.reporter_email),
      });
      lines.push(
        [
          r.display_id,
          r.title,
          r.category,
          r.severity ?? 'unassigned',
          r.status,
          r.affected_asset,
          r.source_type,
          masked.reporterName,
          r.created_at,
        ]
          .map(csvCell)
          .join(',')
      );
    }

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'report_exported',
      targetType: 'report',
      targetId: sharingLevel,
      outcome: 'success',
      reason: `Exported ${rows.length} records (sharingLevel=${sharingLevel}).`,
      ipHash: getClientIpHash(req),
    });

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="triagex-summary.csv"');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.send(lines.join('\n'));
  });

  // Audit any unauthorized 403 attempt under /admin/* (Fix 1)
  router.use('/admin', (req, res, next) => {
    res.on('finish', () => {
      if (res.statusCode === 403) {
        const ctx = resolveSession(req);
        appendAuditLog({
          actorId: ctx?.userId ?? null,
          actorType: 'user',
          action: 'admin_unauthorized_access_attempt',
          targetType: 'admin_route',
          targetId: req.path.slice(0, 120),
          outcome: 'denied',
          reason: `Unauthorized ${req.method} request blocked.`,
          ipHash: getClientIpHash(req),
        });
      }
    });
    next();
  });

  // 8. System Administrator Console (Users, Policies, Handoffs, Backup Drills)
  router.get('/admin/users', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'users')) {
      return res.status(403).json({ error: 'Not found.' });
    }
    const nowIso = new Date().toISOString();
    const rows = db
      .prepare(
        `SELECT u.id, u.failed_login_attempts, u.locked_until,
                (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.revoked_at IS NULL AND s.expires_at > ?) as active_session_count
         FROM users u ORDER BY u.created_at DESC`
      )
      .all(nowIso) as Array<{
      id: string;
      failed_login_attempts: number;
      locked_until: string | null;
      active_session_count: number;
    }>;

    const users: AdminUserRecord[] = [];
    for (const r of rows) {
      const profile = loadUserProfile(r.id);
      if (profile) {
        users.push({
          ...profile,
          failedLoginAttempts: r.failed_login_attempts,
          lockedUntil: r.locked_until,
          activeSessionCount: r.active_session_count,
        });
      }
    }
    return res.json({ users });
  });

  router.post('/admin/users', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'users')) {
      return res.status(403).json({ error: 'System Administrator permission required.' });
    }
    if (getPolicyValue<boolean>('gov_dual_control_enforced', true)) {
      return res.status(409).json({
        code: 'APPROVAL_REQUIRED',
        error: 'Dual control is enforced. Submit a "create_account" Admin Action Request for CISO approval. Users set their own password via a 24-hour single-use activation invitation.',
      });
    }
    if (!requireStepUp(ctx, res)) return;

    const parsed = adminCreateUserSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid user data.' });
    const d = parsed.data;

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(d.email);
    if (existing) {
      return res.status(409).json({ error: 'An account with this email address already exists.' });
    }
    const strengthErr = validatePasswordStrength(d.password, d.email);
    if (strengthErr) return res.status(400).json({ error: strengthErr });

    const newId = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO users (id, email, password_hash, full_name, display_name, department, job_title, is_active, email_verified, is_verified_external, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?)`
    ).run(
      newId,
      d.email,
      hashPassword(d.password),
      d.fullName,
      d.fullName.split(' ')[0] || d.fullName,
      d.department,
      d.jobTitle,
      d.roles.includes('external_reporter') ? 1 : 0,
      now
    );

    const insRole = db.prepare('INSERT INTO user_roles (user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?)');
    for (const r of d.roles) {
      insRole.run(newId, r, ctx.userId, now);
    }

    recordSimulatedEmail(d.email, 'Your TriageX account has been created', `Assigned role(s): ${d.roles.join(', ')}.`);
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'admin_user_created',
      targetType: 'user',
      targetId: newId,
      outcome: 'success',
      reason: `${d.roles.join(',')} — ${d.reason}`,
      ipHash: getClientIpHash(req),
    });

    flushDatabaseWal();
    void safeSyncUser(db, newId);
    return res.status(201).json({ user: loadUserProfile(newId) });
  });

  // System Admin: assign a user-supplied test password to the 9 primary-actor demo accounts (never hardcoded)
  router.post('/admin/seed-demo-accounts', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'users') || !ctx.roles.includes('system_admin')) {
      return res.status(403).json({ error: 'System Administrator permission required.' });
    }
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const strengthErr = validatePasswordStrength(password, 'demo@indusgrid-demo.example');
    if (strengthErr) return res.status(400).json({ error: strengthErr });

    const hashed = hashPassword(password);
    const demoRows = db
      .prepare(
        `SELECT id, email FROM users
         WHERE (email LIKE '%@indusgrid-demo.example' OR email LIKE '%@vendor-partner.example' OR email LIKE '%@supplier-demo.example')
           AND id != '11111111-1111-4111-8111-111111111101'`
      )
      .all() as Array<{ id: string; email: string }>;

    const upd = db.prepare('UPDATE users SET password_hash = ?, failed_login_attempts = 0, locked_until = NULL, is_active = 1 WHERE id = ?');
    for (const row of demoRows) {
      upd.run(hashed, row.id);
      void safeSyncUser(db, row.id);
    }

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'demo_accounts_seeded',
      targetType: 'users',
      targetId: 'demo-accounts',
      outcome: 'success',
      reason: `Configured test passwords for ${demoRows.length} demo testing account(s).`,
      ipHash: getClientIpHash(req),
    });
    flushDatabaseWal();

    return res.json({
      ok: true,
      updatedCount: demoRows.length,
      accounts: demoRows.map((r) => r.email),
    });
  });

  router.post('/admin/users/assign-missing-passwords', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'users')) {
      return res.status(403).json({ error: 'System Administrator permission required.' });
    }
    return res.status(409).json({
      code: 'ADMIN_PASSWORD_RETIRED',
      error: 'Administrator-assigned passwords are retired for accountability. Submit an "issue_credentials" Admin Action Request to send a single-use 24-hour activation invitation.',
    });
  });

  // User-initiated password-change requests (required before a System Admin may change a user's password)
  router.get('/password-requests/mine', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const nowIso = new Date().toISOString();
    db.prepare(
      `UPDATE password_change_requests SET status = 'expired' WHERE user_id = ? AND status = 'pending' AND expires_at < ?`
    ).run(ctx.userId, nowIso);
    const rows = db
      .prepare(
        `SELECT r.id, r.reason, r.status, r.requested_at as requestedAt, r.expires_at as expiresAt,
                r.handled_at as handledAt, r.admin_note as adminNote, h.full_name as handledByName
         FROM password_change_requests r
         LEFT JOIN users h ON h.id = r.handled_by
         WHERE r.user_id = ?
         ORDER BY r.requested_at DESC LIMIT 10`
      )
      .all(ctx.userId);
    return res.json({ requests: rows });
  });

  router.post('/password-requests', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const rl = checkRateLimit(`pw_req:${ctx.userId}`, 5, 60 * 60_000);
    if (!rl.allowed) {
      return res.status(429).json({ error: `Too many requests. Wait ${rl.retryAfterSec} seconds.` });
    }
    const reason = String(req.body?.reason ?? '').trim();
    if (reason.length < 10 || reason.length > 500) {
      return res.status(400).json({ error: 'Provide a reason between 10 and 500 characters.' });
    }
    const now = new Date();
    const nowIso = now.toISOString();
    const expiresAt = new Date(now.getTime() + 24 * 60 * 60_000).toISOString();
    db.prepare(
      `UPDATE password_change_requests SET status = 'expired' WHERE user_id = ? AND status = 'pending' AND expires_at < ?`
    ).run(ctx.userId, nowIso);

    const id = crypto.randomUUID();
    try {
      db.prepare(
        `INSERT INTO password_change_requests (id, user_id, reason, status, requested_at, expires_at)
         VALUES (?, ?, ?, 'pending', ?, ?)`
      ).run(id, ctx.userId, reason, nowIso, expiresAt);
    } catch (err) {
      const msg = err instanceof Error ? err.message : '';
      if (msg.includes('UNIQUE') || msg.includes('idx_password_req_one_open')) {
        return res.status(409).json({
          code: 'OPEN_PASSWORD_REQUEST_EXISTS',
          error: 'You already have a pending password change request. Cancel it or wait for the System Administrator.',
        });
      }
      throw err;
    }

    const admins = db
      .prepare(
        `SELECT DISTINCT u.id FROM users u JOIN user_roles ur ON ur.user_id = u.id
         WHERE ur.role = 'system_admin' AND u.is_active = 1 AND u.id != ?`
      )
      .all(ctx.userId) as Array<{ id: string }>;
    for (const adm of admins) {
      createNotification({
        incidentId: null,
        recipientId: adm.id,
        event: 'password_change_requested',
        message: `${ctx.user.fullName} submitted a password change request (valid 24h).`,
      });
    }

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'password_change_requested',
      targetType: 'password_change_request',
      targetId: id,
      outcome: 'success',
      reason,
      ipHash: getClientIpHash(req),
    });

    return res.status(201).json({
      request: { id, reason, status: 'pending', requestedAt: nowIso, expiresAt },
    });
  });

  router.post('/password-requests/:id/cancel', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Request not found.' });
    const row = db
      .prepare('SELECT id, user_id, status FROM password_change_requests WHERE id = ? LIMIT 1')
      .get(req.params.id) as { id: string; user_id: string; status: string } | undefined;
    if (!row || row.user_id !== ctx.userId) return res.status(404).json({ error: 'Request not found.' });
    if (row.status !== 'pending') return res.status(409).json({ error: 'Only pending requests can be cancelled.' });
    const nowIso = new Date().toISOString();
    db.prepare(
      `UPDATE password_change_requests SET status = 'cancelled', handled_by = ?, handled_at = ?, admin_note = 'Cancelled by requester.' WHERE id = ?`
    ).run(ctx.userId, nowIso, row.id);
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'password_change_request_cancelled',
      targetType: 'password_change_request',
      targetId: row.id,
      outcome: 'success',
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true });
  });

  router.get('/admin/password-requests', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'users')) {
      return res.status(403).json({ error: 'System Administrator permission required.' });
    }
    const nowIso = new Date().toISOString();
    db.prepare(
      `UPDATE password_change_requests SET status = 'expired' WHERE status = 'pending' AND expires_at < ?`
    ).run(nowIso);
    const rows = db
      .prepare(
        `SELECT r.id, r.user_id as userId, u.full_name as userName, u.email as userEmail,
                r.reason, r.status, r.requested_at as requestedAt, r.expires_at as expiresAt,
                r.handled_at as handledAt, r.admin_note as adminNote, h.full_name as handledByName
         FROM password_change_requests r
         JOIN users u ON u.id = r.user_id
         LEFT JOIN users h ON h.id = r.handled_by
         ORDER BY CASE r.status WHEN 'pending' THEN 0 ELSE 1 END, r.requested_at DESC
         LIMIT 50`
      )
      .all();
    return res.json({ requests: rows });
  });

  router.post('/admin/password-requests/:id/reject', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'users')) {
      return res.status(403).json({ error: 'System Administrator permission required.' });
    }
    if (!requireStepUp(ctx, res)) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Request not found.' });
    const note = String(req.body?.reason ?? '').trim();
    if (note.length < 10 || note.length > 500) {
      return res.status(400).json({ error: 'Provide a rejection reason (10–500 characters).' });
    }
    const row = db
      .prepare('SELECT id, user_id, status FROM password_change_requests WHERE id = ? LIMIT 1')
      .get(req.params.id) as { id: string; user_id: string; status: string } | undefined;
    if (!row) return res.status(404).json({ error: 'Request not found.' });
    if (row.user_id === ctx.userId) {
      return res.status(403).json({ error: 'You cannot decide your own password change request.' });
    }
    if (row.status !== 'pending') {
      return res.status(409).json({ error: 'Only pending password change requests can be rejected.' });
    }
    const nowIso = new Date().toISOString();
    db.prepare(
      `UPDATE password_change_requests SET status = 'rejected', handled_by = ?, handled_at = ?, admin_note = ? WHERE id = ?`
    ).run(ctx.userId, nowIso, note, row.id);
    createNotification({
      incidentId: null,
      recipientId: row.user_id,
      event: 'password_change_request_rejected',
      message: `Your password change request was declined: ${note}`,
    });
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'password_change_request_rejected',
      targetType: 'password_change_request',
      targetId: row.id,
      outcome: 'success',
      reason: note,
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true });
  });

  router.post('/admin/users/:id/password', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'users')) {
      return res.status(403).json({ error: 'System Administrator permission required.' });
    }
    if (!requireStepUp(ctx, res)) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'User not found.' });

    const parsed = adminSetPasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid password payload.' });
    }

    const target = loadUserProfile(req.params.id);
    if (!target) return res.status(404).json({ error: 'User not found.' });

    const nowIso = new Date().toISOString();
    db.prepare(
      `UPDATE password_change_requests SET status = 'expired' WHERE user_id = ? AND status = 'pending' AND expires_at < ?`
    ).run(req.params.id, nowIso);

    const openReq = db
      .prepare(
        `SELECT id FROM password_change_requests
         WHERE user_id = ? AND status = 'pending' AND expires_at >= ?
         ORDER BY requested_at DESC LIMIT 1`
      )
      .get(req.params.id, nowIso) as { id: string } | undefined;

    const strengthErr = validatePasswordStrength(parsed.data.password, target.email);
    if (strengthErr) return res.status(400).json({ error: strengthErr });

    const hashed = hashPassword(parsed.data.password);
    db.prepare(
      'UPDATE users SET password_hash = ?, failed_login_attempts = 0, locked_until = NULL WHERE id = ?'
    ).run(hashed, req.params.id);

    if (openReq) {
      db.prepare(
        `UPDATE password_change_requests
         SET status = 'fulfilled', handled_by = ?, handled_at = ?, admin_note = ?
         WHERE id = ? AND status = 'pending'`
      ).run(ctx.userId, nowIso, parsed.data.reason, openReq.id);
    }

    if (parsed.data.revokeOtherSessions !== false) {
      db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL').run(
        nowIso,
        req.params.id,
        ctx.sessionId
      );
    }

    createNotification({
      incidentId: null,
      recipientId: target.id,
      event: 'password_changed_by_admin',
      message: 'Your account password was updated by a System Administrator. Please change your password in Profile & Privacy if you did not expect this.',
    });
    recordSimulatedEmail(
      target.email,
      'Your TriageX password was updated',
      'A System Administrator updated your account password. If you did not request this change, contact the security team immediately.'
    );
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: openReq ? 'admin_password_changed_on_user_request' : 'admin_password_changed',
      targetType: 'user',
      targetId: req.params.id,
      outcome: 'success',
      reason: openReq ? `request=${openReq.id} — ${parsed.data.reason}` : parsed.data.reason,
      ipHash: getClientIpHash(req),
    });

    flushDatabaseWal();
    void safeSyncUser(db, req.params.id);
    return res.json({ user: loadUserProfile(req.params.id), fulfilledRequestId: openReq?.id ?? null });
  });

  router.post('/admin/users/:id/email', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'users')) {
      return res.status(403).json({ error: 'System Administrator permission required.' });
    }
    if (!requireStepUp(ctx, res)) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'User not found.' });

    const parsed = adminSetEmailSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid email payload.' });
    }

    const newEmail = parsed.data.email;
    if (isDisposableEmail(newEmail)) {
      return res.status(400).json({ error: 'Disposable email addresses are not allowed.' });
    }

    const target = loadUserProfile(req.params.id);
    if (!target) return res.status(404).json({ error: 'User not found.' });

    const clash = db
      .prepare('SELECT id FROM users WHERE lower(trim(email)) = lower(trim(?)) AND id != ?')
      .get(newEmail, req.params.id) as { id: string } | undefined;
    if (clash) {
      return res.status(409).json({ error: 'That email address is already assigned to another account.' });
    }

    const oldEmail = target.email;
    const nowIso = new Date().toISOString();
    db.prepare('UPDATE users SET email = ? WHERE id = ?').run(newEmail, req.params.id);

    if (parsed.data.revokeOtherSessions) {
      db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL').run(
        nowIso,
        req.params.id,
        ctx.sessionId
      );
    }

    createNotification({
      incidentId: null,
      recipientId: target.id,
      event: 'email_changed_by_admin',
      message: `Your sign-in email address was updated by a System Administrator to ${newEmail}.`,
    });
    recordSimulatedEmail(
      oldEmail,
      'Your TriageX email address was changed',
      `A System Administrator changed your account email address from ${oldEmail} to ${newEmail}.`
    );
    recordSimulatedEmail(
      newEmail,
      'Your TriageX email address was updated',
      `Your account now uses ${newEmail} for sign-in and notifications.`
    );
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'admin_email_changed',
      targetType: 'user',
      targetId: req.params.id,
      outcome: 'success',
      reason: `${oldEmail} -> ${newEmail} — ${parsed.data.reason}`,
      ipHash: getClientIpHash(req),
    });
    flushDatabaseWal();
    void safeSyncUser(db, req.params.id);

    return res.json({ user: loadUserProfile(req.params.id) });
  });

  router.post('/admin/users/:id/unlock', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'users')) {
      return res.status(403).json({ error: 'System Administrator permission required.' });
    }
    if (!requireStepUp(ctx, res)) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'User not found.' });

    const parsed = adminUserReasonSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Reason required.' });

    const target = loadUserProfile(req.params.id);
    if (!target) return res.status(404).json({ error: 'User not found.' });

    db.prepare('UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?').run(req.params.id);
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'admin_user_unlocked',
      targetType: 'user',
      targetId: req.params.id,
      outcome: 'success',
      reason: parsed.data.reason,
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true });
  });

  router.post('/admin/users/:id/revoke-sessions', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'users')) {
      return res.status(403).json({ error: 'System Administrator permission required.' });
    }
    if (!requireStepUp(ctx, res)) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'User not found.' });

    const parsed = adminUserReasonSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Reason required.' });

    const target = loadUserProfile(req.params.id);
    if (!target) return res.status(404).json({ error: 'User not found.' });

    db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL').run(
      new Date().toISOString(),
      req.params.id,
      ctx.sessionId
    );
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'admin_sessions_revoked',
      targetType: 'user',
      targetId: req.params.id,
      outcome: 'success',
      reason: parsed.data.reason,
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true });
  });

  router.post('/admin/users/:id/reset-mfa', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'users')) {
      return res.status(403).json({ error: 'System Administrator permission required.' });
    }
    if (!requireStepUp(ctx, res)) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'User not found.' });

    const parsed = adminUserReasonSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Reason required.' });

    const target = loadUserProfile(req.params.id);
    if (!target) return res.status(404).json({ error: 'User not found.' });

    db.prepare('UPDATE users SET mfa_enabled = 0, totp_secret = NULL, recovery_codes_hash = NULL WHERE id = ?').run(req.params.id);
    flushDatabaseWal();
    recordSimulatedEmail(
      target.email,
      'Two-step verification reset',
      'A System Administrator reset your authenticator enrollment. Please re-enroll in Profile & Privacy on your next sign-in.'
    );
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'admin_mfa_reset',
      targetType: 'user',
      targetId: req.params.id,
      outcome: 'success',
      reason: parsed.data.reason,
      ipHash: getClientIpHash(req),
    });
    return res.json({ user: loadUserProfile(req.params.id) });
  });

  router.patch('/admin/users/:id', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'users')) {
      return res.status(403).json({ error: 'System Administrator permission required.' });
    }
    if (getPolicyValue<boolean>('gov_dual_control_enforced', true)) {
      return res.status(409).json({
        code: 'APPROVAL_REQUIRED',
        error: 'Dual control is enforced. Submit a CISO-approved Admin Action Request (set_account_enabled, verify_external_reporter, or change_role_team) or use Emergency Suspension for suspected compromise.',
      });
    }
    if (!requireStepUp(ctx, res)) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'User not found.' });

    const parsed = adminUpdateUserSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid update.' });

    const target = loadUserProfile(req.params.id);
    if (!target) return res.status(404).json({ error: 'User not found.' });

    if (parsed.data.roles && req.params.id === ctx.userId) {
      return res.status(403).json({ error: 'System Administrators cannot change their own roles.' });
    }

    // Cannot disable the last active System Administrator
    if (parsed.data.isActive === false && target.roles.includes('system_admin')) {
      const otherAdmins = db
        .prepare(
          `SELECT COUNT(*) as c FROM users u JOIN user_roles ur ON u.id = ur.user_id
           WHERE ur.role = 'system_admin' AND u.is_active = 1 AND u.id != ?`
        )
        .get(req.params.id) as { c: number };
      if (otherAdmins.c === 0) {
        return res.status(400).json({ error: 'Cannot disable the last active System Administrator.' });
      }
    }

    // Cannot disable or demote the last active Security Manager / CISO (Fix 2 §5)
    const removingCiso =
      target.roles.includes('security_manager') &&
      (parsed.data.isActive === false || (parsed.data.roles && !parsed.data.roles.includes('security_manager')));
    if (removingCiso) {
      const otherCisOs = db
        .prepare(
          `SELECT COUNT(*) as c FROM users u JOIN user_roles ur ON u.id = ur.user_id
           WHERE ur.role = 'security_manager' AND u.is_active = 1 AND u.id != ?`
        )
        .get(req.params.id) as { c: number };
      if (otherCisOs.c === 0) {
        return res.status(400).json({ error: 'Cannot disable or demote the last active Security Manager / CISO.' });
      }
    }

    if (parsed.data.isActive !== undefined) {
      db.prepare('UPDATE users SET is_active = ? WHERE id = ?').run(parsed.data.isActive ? 1 : 0, req.params.id);
    }
    if (parsed.data.isVerifiedExternal !== undefined) {
      db.prepare('UPDATE users SET is_verified_external = ? WHERE id = ?').run(
        parsed.data.isVerifiedExternal ? 1 : 0,
        req.params.id
      );
    }
    if (parsed.data.roles) {
      db.prepare('DELETE FROM user_roles WHERE user_id = ?').run(req.params.id);
      const insRole = db.prepare('INSERT INTO user_roles (user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?)');
      for (const r of parsed.data.roles) {
        insRole.run(req.params.id, r, ctx.userId, new Date().toISOString());
      }
      db.prepare('UPDATE users SET requested_role = NULL WHERE id = ?').run(req.params.id);
    }

    recordSimulatedEmail(target.email, 'Account permissions updated', `Administrator update: ${parsed.data.reason}`);
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'admin_user_updated',
      targetType: 'user',
      targetId: req.params.id,
      outcome: 'success',
      reason: parsed.data.reason,
      ipHash: getClientIpHash(req),
    });
    flushDatabaseWal();
    void safeSyncUser(db, req.params.id);

    return res.json({ user: loadUserProfile(req.params.id) });
  });

  router.get('/admin/policies', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'policies')) {
      return res.status(403).json({ error: 'Not authorized to view policy configuration.' });
    }
    const rows = db.prepare('SELECT key, value_json, updated_at FROM policy_settings ORDER BY key ASC').all() as Array<{
      key: string;
      value_json: string;
      updated_at: string;
    }>;
    const settings: Record<string, unknown> = {};
    for (const r of rows) {
      settings[r.key] = JSON.parse(r.value_json);
    }
    return res.json({ settings });
  });

  router.patch('/admin/policies', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('system_admin')) {
      return res.status(403).json({ error: 'Only System Administrator can change system policy settings.' });
    }
    if (getPolicyValue<boolean>('gov_dual_control_enforced', true)) {
      return res.status(409).json({
        code: 'APPROVAL_REQUIRED',
        error: 'Dual control is enforced. Submit a "change_policy" Admin Action Request for CISO approval in Access Governance.',
      });
    }
    if (!requireStepUp(ctx, res)) return;

    const updates = req.body?.updates as Record<string, unknown> | undefined;
    const reason = String(req.body?.reason ?? '').trim();
    if (!updates || reason.length < 5) {
      return res.status(400).json({ error: 'Provide policy updates and a documented reason.' });
    }

    const allowedKeys = new Set([
      'triage_target_high_min',
      'triage_target_other_min',
      'escalation_critical_min',
      'escalation_high_min',
      'retention_days',
      'evidence_max_mb',
      'review_due_days',
      'duplicate_window_minutes',
      'idle_timeout_min',
      'ai_enabled',
      'assistant_enabled',
      'passkeys_enabled',
      'gov_signed_approval_doc_enabled',
      'gov_emergency_suspend_enabled',
      'maintenance_read_only',
    ]);

    const now = new Date().toISOString();
    const upsert = db.prepare(
      'INSERT INTO policy_settings (key, value_json, updated_by, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_by = excluded.updated_by, updated_at = excluded.updated_at'
    );

    for (const [k, v] of Object.entries(updates)) {
      if (!allowedKeys.has(k)) continue;
      upsert.run(k, JSON.stringify(v), ctx.userId, now);
    }

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'policy_settings_updated',
      targetType: 'policy',
      targetId: Object.keys(updates).join(','),
      outcome: 'success',
      reason,
      ipHash: getClientIpHash(req),
    });
    flushDatabaseWal();
    void safeSyncPolicies(db);

    return res.json({ ok: true });
  });

  router.get('/admin/handoff-tickets', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'handoff_tickets')) {
      return res.status(403).json({ error: 'System Administrator permission required.' });
    }
    const tickets = db
      .prepare(
        `SELECT id, user_id as userId, user_email as userEmail, summary, status, admin_reply as adminReply,
                created_at as createdAt, resolved_at as resolvedAt
         FROM handoff_tickets ORDER BY created_at DESC`
      )
      .all();
    return res.json({ tickets });
  });

  router.patch('/admin/handoff-tickets/:id', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasPermission(ctx.roles, 'handoff_tickets')) {
      return res.status(403).json({ error: 'System Administrator permission required.' });
    }
    const reply = String(req.body?.adminReply ?? '').trim();
    const status = req.body?.status === 'resolved' ? 'resolved' : 'in_progress';
    const now = new Date().toISOString();
    db.prepare('UPDATE handoff_tickets SET status = ?, admin_reply = ?, resolved_at = ? WHERE id = ?').run(
      status,
      reply || null,
      status === 'resolved' ? now : null,
      req.params.id
    );
    const ticket = db.prepare('SELECT user_email FROM handoff_tickets WHERE id = ?').get(req.params.id) as
      | { user_email: string | null }
      | undefined;
    if (ticket?.user_email && reply) {
      recordSimulatedEmail(ticket.user_email, 'Update on your TriageX support request', reply);
    }
    return res.json({ ok: true });
  });

  router.get('/admin/backup-status', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('it_admin') && !ctx.roles.includes('system_admin') && !ctx.roles.includes('auditor')) {
      return res.status(403).json({ error: 'Not authorized to view backup status.' });
    }
    const drills = db
      .prepare(
        `SELECT b.id, u.full_name as initiatedByName, b.status, b.duration_ms as durationMs,
                b.record_count as recordCount, b.created_at as createdAt
         FROM backup_drills b JOIN users u ON b.initiated_by = u.id
         ORDER BY b.created_at DESC LIMIT 10`
      )
      .all();
    return res.json({ drills });
  });

  router.post('/admin/backup-restore-drill', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('it_admin') && !ctx.roles.includes('system_admin')) {
      return res.status(403).json({ error: 'Only IT Administrator or System Administrator can run backup drills.' });
    }
    const t0 = Date.now();
    const count = (db.prepare('SELECT COUNT(*) as c FROM incidents').get() as { c: number }).c;
    const integrity = db.prepare('PRAGMA integrity_check').get() as { integrity_check: string };
    const status = integrity.integrity_check === 'ok' ? 'verified_ok' : 'failed';
    const durationMs = Math.max(12, Date.now() - t0);
    const now = new Date().toISOString();

    db.prepare('INSERT INTO backup_drills (id, initiated_by, status, duration_ms, record_count, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(
      crypto.randomUUID(),
      ctx.userId,
      status,
      durationMs,
      count,
      now
    );
    db.prepare("UPDATE connectors SET last_seen_at = ? WHERE name = 'backup_recovery'").run(now);

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'backup_restore_drill',
      targetType: 'database',
      targetId: 'cims.db',
      outcome: status === 'verified_ok' ? 'success' : 'failed',
      reason: `SIMULATED restore verification (${count} incident records checked).`,
      ipHash: getClientIpHash(req),
    });

    return res.json({ ok: true, status, durationMs, recordCount: count });
  });

  // 9. Optional Advisory AI (Prompt 9)
  const aiActionBodySchema = z.object({
    incidentId: z.string().regex(RX.uuid),
  });

  router.get('/ai/providers', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    return res.json(getAiConfigurationStatus());
  });

  router.post('/ai/triage-suggest', async (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('security_analyst') && !ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Only Security Analysts or Security Manager / CISO can request triage suggestions.' });
    }
    const rl = checkRateLimit(`ai:${ctx.userId}`, 15, 60_000);
    if (!rl.allowed) return res.status(429).json({ error: 'AI rate limit reached. Please wait briefly.' });

    const parsedBody = aiActionBodySchema.safeParse(req.body ?? {});
    if (!parsedBody.success) return res.status(404).json({ error: 'Incident not found.' });
    const incidentId = parsedBody.data.incidentId;

    const raw = db.prepare('SELECT * FROM incidents WHERE id = ?').get(incidentId) as Record<string, unknown> | undefined;
    if (!raw) return res.status(404).json({ error: 'Incident not found.' });

    const aiEnabled = getPolicyValue<boolean>('ai_enabled', true);
    const result = await suggestTriageForIncident({
      title: String(raw.title),
      description: String(raw.description),
      affectedAsset: String(raw.affected_asset),
      sourceType: String(raw.source_type),
      aiEnabled,
    });

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'ai_triage_requested',
      targetType: 'incident',
      targetId: incidentId,
      outcome: result.available ? 'success' : 'failed',
      reason: result.available ? `Model=${result.model}` : result.reason,
      ipHash: getClientIpHash(req),
    });

    return res.json(result);
  });

  router.post('/ai/summarize', async (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('security_analyst') && !ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Only Security Analysts or Security Manager / CISO can request AI summaries.' });
    }
    const rl = checkRateLimit(`ai:${ctx.userId}`, 15, 60_000);
    if (!rl.allowed) return res.status(429).json({ error: 'AI rate limit reached.' });

    const parsedBody = aiActionBodySchema.safeParse(req.body ?? {});
    if (!parsedBody.success) return res.status(404).json({ error: 'Incident not found.' });
    const incidentId = parsedBody.data.incidentId;

    const raw = db.prepare('SELECT * FROM incidents WHERE id = ?').get(incidentId) as Record<string, unknown> | undefined;
    if (!raw) return res.status(404).json({ error: 'Incident not found.' });

    const notes = db
      .prepare('SELECT kind, body, at FROM incident_notes WHERE incident_id = ? ORDER BY at ASC')
      .all(incidentId) as Array<{ kind: string; body: string; at: string }>;

    const aiEnabled = getPolicyValue<boolean>('ai_enabled', true);
    const result = await summarizeIncidentForRole({
      displayId: String(raw.display_id),
      title: String(raw.title),
      status: String(raw.status),
      severity: raw.severity ? String(raw.severity) : null,
      notes,
      aiEnabled,
    });

    return res.json(result);
  });

  // 10. 24/7 Support Desk Assistant (Prompt 11)
  router.get('/support/history', (req, res) => {
    const ctx = resolveSession(req);
    const visitorKey = ctx ? `user:${ctx.userId}` : `anon:${getClientIpHash(req)}`;
    const rows = db
      .prepare(
        'SELECT id, role, body, tool_action as toolAction, helpful, created_at as createdAt FROM support_messages WHERE visitor_key = ? ORDER BY created_at ASC LIMIT 40'
      )
      .all(visitorKey);
    return res.json({ messages: rows });
  });

  router.delete('/support/history', (req, res) => {
    const ctx = resolveSession(req);
    const visitorKey = ctx ? `user:${ctx.userId}` : `anon:${getClientIpHash(req)}`;
    db.prepare('DELETE FROM support_messages WHERE visitor_key = ?').run(visitorKey);
    return res.json({ ok: true });
  });

  router.post('/support/chat', async (req, res) => {
    const ctx = resolveSession(req);
    const ipHash = getClientIpHash(req);
    const rl = checkRateLimit(`support:${ctx ? ctx.userId : ipHash}`, 20, 60_000);
    if (!rl.allowed) {
      return res.status(429).json({ error: 'Support chat rate limit reached. Please wait a moment.' });
    }

    const parsed = supportChatSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid message.' });
    }

    const visitorKey = ctx ? `user:${ctx.userId}` : `anon:${ipHash}`;
    const now = new Date().toISOString();
    const userMsgId = crypto.randomUUID();
    db.prepare('INSERT INTO support_messages (id, user_id, visitor_key, role, body, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(
      userMsgId,
      ctx?.userId ?? null,
      visitorKey,
      'user',
      parsed.data.message,
      now
    );

    const history = db
      .prepare('SELECT role, body FROM support_messages WHERE visitor_key = ? ORDER BY created_at DESC LIMIT 6')
      .all(visitorKey)
      .reverse() as Array<{ role: string; body: string }>;

    let ownReportsSummary = '';
    if (ctx) {
      const own = db
        .prepare('SELECT display_id, status FROM incidents WHERE reporter_id = ? ORDER BY created_at DESC LIMIT 5')
        .all(ctx.userId) as Array<{ display_id: string; status: string }>;
      if (own.length > 0) {
        ownReportsSummary = own.map((o) => `${o.display_id} (${o.status})`).join(', ');
      }
      const roleReqSummary = govBundle.service.getRequesterStatusSummaryForAssistant(ctx.userId);
      if (roleReqSummary) {
        ownReportsSummary = ownReportsSummary
          ? `${ownReportsSummary} | Role request (read-only): ${roleReqSummary}`
          : `Role request (read-only): ${roleReqSummary}`;
      }
    }

    const assistantEnabled = getPolicyValue<boolean>('assistant_enabled', true);
    const result = await generateSupportAssistantReply({
      userMessage: parsed.data.message,
      history,
      context: {
        isAuthenticated: Boolean(ctx),
        roleSummary: ctx ? ctx.roles.join(', ') : 'Signed-out visitor',
        currentScreen: parsed.data.currentScreen ?? 'Workspace',
        ownReportsSummary,
        assistantEnabled,
      },
    });

    const botMsgId = crypto.randomUUID();
    db.prepare(
      'INSERT INTO support_messages (id, user_id, visitor_key, role, body, tool_action, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).run(botMsgId, ctx?.userId ?? null, visitorKey, 'assistant', result.reply, result.suggestedAction ?? null, new Date().toISOString());

    return res.json({
      message: {
        id: botMsgId,
        role: 'assistant',
        body: result.reply,
        toolAction: result.suggestedAction ?? null,
        helpful: null,
        createdAt: new Date().toISOString(),
      },
    });
  });

  router.post('/support/handoff', (req, res) => {
    const ctx = resolveSession(req);
    const summary = String(req.body?.summary ?? '').trim().slice(0, 600);
    const contactEmail = ctx ? ctx.user.email : String(req.body?.email ?? '').trim().toLowerCase();
    if (summary.length < 10) {
      return res.status(400).json({ error: 'Please write a short summary (at least 10 characters) for the administrator.' });
    }
    const id = crypto.randomUUID();
    db.prepare('INSERT INTO handoff_tickets (id, user_id, user_email, summary, status, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(
      id,
      ctx?.userId ?? null,
      RX.email.test(contactEmail) ? contactEmail : null,
      summary,
      'open',
      new Date().toISOString()
    );
    appendAuditLog({
      actorId: ctx?.userId ?? null,
      actorType: 'user',
      action: 'support_handoff_created',
      targetType: 'handoff_ticket',
      targetId: id,
      outcome: 'success',
      ipHash: getClientIpHash(req),
    });
    return res.status(201).json({
      id,
      message: "I've passed this to the System Administrator. You'll receive an email when they reply.",
    });
  });

  router.post('/support/feedback', (req, res) => {
    const messageId = String(req.body?.messageId ?? '');
    const helpful = Boolean(req.body?.helpful);
    if (!RX.uuid.test(messageId)) return res.status(400).json({ error: 'Invalid message ID.' });
    db.prepare('UPDATE support_messages SET helpful = ? WHERE id = ?').run(helpful ? 1 : 0, messageId);
    return res.json({ ok: true });
  });

  // Guided report extraction strictly from the user's own text — never auto-submits (Fix 11)
  router.post('/support/extract-report', async (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const rl = checkRateLimit(`extract:${ctx.userId}`, 20, 10 * 60_000);
    if (!rl.allowed) return res.status(429).json({ error: 'Please wait a moment before trying again.' });
    const statement = String(req.body?.statement ?? '').trim().slice(0, 2000);
    if (statement.length < 10) {
      return res.status(400).json({ error: 'Please describe what happened in at least 10 characters.' });
    }
    const services = new CimsServiceContainer(db);
    const draft = await services.aiGateway.extractGuidedIncidentReport(
      statement,
      getPolicyValue<boolean>('assistant_enabled', true)
    );
    return res.json({ draft });
  });

  // Admin-only automated assistant quota & health view (Fix 10 §8)
  router.get('/admin/assistant-status', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('system_admin') && !ctx.roles.includes('it_admin') && !ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Not found.' });
    }
    const services = new CimsServiceContainer(db);
    return res.json(services.aiGateway.getAdminStatus());
  });

  const appServices = new CimsServiceContainer(db);

  // Honest malware scanner availability status (Architecture Spec §7 & Phase 6)
  router.get('/documents/scanner-status', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    return res.json(appServices.documentService.getScannerStatus());
  });

  // Unit 9: Teams & People directory — strictly limited to System Admin, IT Admin (view-only), CISO, and Executive
  router.get('/directory', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const allowed = ctx.roles.some((r) =>
      ['system_admin', 'it_admin', 'security_manager', 'executive'].includes(r)
    );
    if (!allowed) {
      return res.status(403).json({ error: 'Not authorized to view the Teams & People directory.' });
    }

    const departments = db
      .prepare('SELECT id, name, parent_id as parentId, kind, sort_order FROM departments WHERE is_active = 1 ORDER BY sort_order ASC, name ASC')
      .all() as Array<{ id: string; name: string; parentId: string | null; kind: 'leadership' | 'security_office' | 'it' | 'audit' | 'business'; sort_order: number }>;

    const wings = db
      .prepare('SELECT id, name, specialty FROM response_teams WHERE is_active = 1 ORDER BY name ASC')
      .all() as Array<{ id: string; name: string; specialty: string }>;

    const users = db
      .prepare(
        `SELECT u.id, u.full_name as fullName, u.email, u.department, u.avatar_url as avatarUrl
         FROM users u
         WHERE u.is_active = 1
           AND NOT EXISTS (
             SELECT 1 FROM user_roles er
             WHERE er.user_id = u.id AND er.role = 'external_reporter'
           )
         ORDER BY u.full_name ASC`
      )
      .all() as Array<{ id: string; fullName: string; email: string; department: string; avatarUrl: string | null }>;

    const grantMemberships = db
      .prepare('SELECT user_id as userId, team_id as teamId, level FROM team_members')
      .all() as Array<{ userId: string; teamId: string; level: 'junior' | 'senior' }>;
    const hasWingTable = db
      .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='wing_memberships'")
      .get();
    const directMemberships = hasWingTable
      ? (db
          .prepare('SELECT user_id as userId, team_id as teamId, level FROM wing_memberships')
          .all() as Array<{ userId: string; teamId: string; level: 'junior' | 'senior' }>)
      : [];
    const membershipKey = new Set<string>();
    const memberships: Array<{ userId: string; teamId: string; level: 'junior' | 'senior' }> = [];
    for (const m of [...directMemberships, ...grantMemberships]) {
      const k = `${m.userId}:${m.teamId}`;
      if (membershipKey.has(k)) continue;
      membershipKey.add(k);
      memberships.push(m);
    }
    const memberByUser = new Map<string, Array<{ teamId: string; level: 'junior' | 'senior' }>>();
    for (const m of memberships) {
      const list = memberByUser.get(m.userId) ?? [];
      list.push({ teamId: m.teamId, level: m.level });
      memberByUser.set(m.userId, list);
    }

    const activeDeptNames = new Set(departments.map((d) => d.name.toLowerCase()));
    const rankLevel = (lvl: 'head' | 'senior' | 'junior' | 'member') =>
      lvl === 'head' ? 0 : lvl === 'senior' ? 1 : lvl === 'member' ? 2 : 3;

    const toPerson = (
      u: { id: string; fullName: string; email: string; department: string; avatarUrl: string | null },
      wingLevel?: 'junior' | 'senior' | null,
      wingId?: string | null
    ) => {
      const roles = getUserRoles(u.id);
      const isHead = roles.includes('security_manager') || roles.includes('executive') || roles.includes('auditor') || roles.includes('system_admin') || roles.includes('it_admin');
      const level: 'head' | 'senior' | 'junior' | 'member' = wingLevel
        ? wingLevel
        : isHead
        ? 'head'
        : 'member';
      const roleLabels = roles.map((r) => {
        const base = ROLE_LABELS[r] ?? r;
        if (wingLevel === 'senior' && r === 'incident_response') return `Senior ${base}`;
        if (wingLevel === 'junior' && r === 'incident_response') return `Junior ${base}`;
        return base;
      });
      return {
        id: u.id,
        fullName: u.fullName,
        email: u.email,
        department: u.department,
        roles,
        roleLabels,
        avatarUrl: u.avatarUrl,
        level,
        wingId: wingId ?? null,
      };
    };

    const deptResult = departments.map((d) => {
      const members = users
        .filter((u) => u.department.toLowerCase() === d.name.toLowerCase())
        .map((u) => {
          const ms = memberByUser.get(u.id) ?? [];
          const bestLevel = ms.some((m) => m.level === 'senior') ? 'senior' : ms.length > 0 ? 'junior' : null;
          return toPerson(u, bestLevel, ms[0]?.teamId ?? null);
        })
        .sort((a, b) => rankLevel(a.level) - rankLevel(b.level) || a.fullName.localeCompare(b.fullName));
      return {
        id: d.id,
        name: d.name,
        parentId: d.parentId,
        kind: d.kind,
        members,
      };
    });

    const wingResult = wings.map((w) => {
      const members = users
        .filter((u) => (memberByUser.get(u.id) ?? []).some((m) => m.teamId === w.id))
        .map((u) => {
          const m = (memberByUser.get(u.id) ?? []).find((x) => x.teamId === w.id)!;
          return toPerson(u, m.level, w.id);
        })
        .sort((a, b) => rankLevel(a.level) - rankLevel(b.level) || a.fullName.localeCompare(b.fullName));
      // Keep inactive business departments out of directory cards completely
      return {
        id: w.id,
        name: w.name,
        specialty: w.specialty,
        members: members.filter((m) => {
          const low = m.department.toLowerCase();
          return !['human resources', 'finance & treasury', 'operations'].includes(low) || activeDeptNames.has(low);
        }),
      };
    });

    const defaultView = ctx.roles.includes('security_manager') ? 'wings' : 'leadership';
    const manageWings = ctx.roles.includes('security_manager');
    const manageDepartments = ctx.roles.includes('system_admin');
    const readOnly =
      ctx.roles.includes('it_admin') &&
      !manageDepartments &&
      !manageWings;

    const eligibleWingUsers = manageWings
      ? users
          .map((u) => {
            const roles = getUserRoles(u.id);
            return { u, roles };
          })
          .filter(({ roles }) =>
            roles.some((r) => ['security_analyst', 'incident_response', 'security_manager'].includes(r))
          )
          .map(({ u, roles }) => ({
            id: u.id,
            fullName: u.fullName,
            email: u.email,
            roleLabels: roles.map((r) => ROLE_LABELS[r] ?? r),
          }))
      : undefined;

    const allDepartments = manageDepartments
      ? (db
          .prepare(
            'SELECT id, name, kind, is_active as isActive FROM departments ORDER BY sort_order ASC, name ASC'
          )
          .all() as Array<{
          id: string;
          name: string;
          kind: 'leadership' | 'security_office' | 'it' | 'audit' | 'business';
          isActive: number;
        }>
        ).map((d) => ({
          id: d.id,
          name: d.name,
          kind: d.kind,
          isActive: Boolean(d.isActive),
        }))
      : undefined;

    return res.json({
      departments: deptResult,
      wings: wingResult,
      defaultView,
      readOnly,
      manageWings,
      manageDepartments,
      ...(eligibleWingUsers ? { eligibleWingUsers } : {}),
      ...(allDepartments ? { allDepartments } : {}),
    });
  });

  // CISO (security_manager) only: add or update a security staff member in a wing
  router.post('/directory/wings/:wingId/members', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Only the CISO can manage security wing members.' });
    }

    const wingId = String(req.params.wingId ?? '').trim();
    const userId = typeof req.body?.userId === 'string' ? req.body.userId.trim() : '';
    const level = req.body?.level === 'senior' || req.body?.level === 'junior' ? req.body.level : null;
    if (!wingId || !userId || !level) {
      return res.status(400).json({ error: 'Wing, user, and level (junior or senior) are required.' });
    }

    const wing = db
      .prepare('SELECT id, name FROM response_teams WHERE id = ? AND is_active = 1')
      .get(wingId) as { id: string; name: string } | undefined;
    if (!wing) {
      return res.status(404).json({ error: 'Security wing not found.' });
    }

    const target = db
      .prepare('SELECT id, full_name as fullName, is_active as isActive FROM users WHERE id = ?')
      .get(userId) as { id: string; fullName: string; isActive: number } | undefined;
    if (!target || !target.isActive) {
      return res.status(404).json({ error: 'Active user account not found.' });
    }

    const targetRoles = getUserRoles(target.id);
    const isSecurityStaff = targetRoles.some((r) =>
      ['security_analyst', 'incident_response', 'security_manager'].includes(r)
    );
    if (!isSecurityStaff) {
      return res.status(400).json({
        error: 'Only active security analysts, responders, or managers can be added to a security wing.',
      });
    }

    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO wing_memberships (user_id, team_id, level, assigned_by, assigned_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(user_id, team_id) DO UPDATE SET
         level = excluded.level,
         assigned_by = excluded.assigned_by,
         assigned_at = excluded.assigned_at`
    ).run(target.id, wing.id, level, ctx.userId, now);

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'wing_member_added',
      targetType: 'response_team',
      targetId: wing.id,
      outcome: 'success',
      reason: `Added ${target.fullName} to ${wing.name} as ${level}.`,
      ipHash: getClientIpHash(req),
    });
    flushDatabaseWal();
    void safeSyncDirectory(db);

    return res.status(200).json({ ok: true, wingId: wing.id, userId: target.id, level });
  });

  // CISO (security_manager) only: remove a member from a security wing
  router.delete('/directory/wings/:wingId/members/:userId', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Only the CISO can manage security wing members.' });
    }

    const wingId = String(req.params.wingId ?? '').trim();
    const userId = String(req.params.userId ?? '').trim();
    const wing = db
      .prepare('SELECT id, name FROM response_teams WHERE id = ?')
      .get(wingId) as { id: string; name: string } | undefined;
    if (!wing) {
      return res.status(404).json({ error: 'Security wing not found.' });
    }

    const info = db
      .prepare('DELETE FROM wing_memberships WHERE team_id = ? AND user_id = ?')
      .run(wing.id, userId);
    if (info.changes === 0) {
      const grantBound = db
        .prepare('SELECT 1 FROM team_members WHERE team_id = ? AND user_id = ?')
        .get(wing.id, userId);
      if (grantBound) {
        return res.status(409).json({
          error: 'This member was placed via a formal role approval grant. Change it through Access Changes.',
        });
      }
      return res.status(404).json({ error: 'Member is not in this security wing.' });
    }

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'wing_member_removed',
      targetType: 'response_team',
      targetId: wing.id,
      outcome: 'success',
      reason: `Removed user ${userId} from ${wing.name}.`,
      ipHash: getClientIpHash(req),
    });
    flushDatabaseWal();
    void safeSyncDirectory(db);

    return res.json({ ok: true, wingId: wing.id, userId });
  });

  // System Admin (system_admin) only: toggle configurable business departments active/inactive
  router.patch('/directory/departments/:deptId', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('system_admin')) {
      return res.status(403).json({ error: 'Only the System Administrator can change department visibility.' });
    }

    const deptId = String(req.params.deptId ?? '').trim();
    const isActive = req.body?.isActive;
    if (typeof isActive !== 'boolean') {
      return res.status(400).json({ error: 'isActive (boolean) is required.' });
    }

    const dept = db
      .prepare('SELECT id, name, kind, is_active as isActive FROM departments WHERE id = ?')
      .get(deptId) as { id: string; name: string; kind: string; isActive: number } | undefined;
    if (!dept) {
      return res.status(404).json({ error: 'Department not found.' });
    }
    if (dept.kind !== 'business') {
      return res.status(400).json({ error: 'Core organization departments cannot be turned off.' });
    }

    db.prepare('UPDATE departments SET is_active = ? WHERE id = ?').run(isActive ? 1 : 0, dept.id);

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'department_visibility_updated',
      targetType: 'department',
      targetId: dept.id,
      outcome: 'success',
      reason: `Set ${dept.name} visibility to ${isActive ? 'shown' : 'hidden'}.`,
      ipHash: getClientIpHash(req),
    });
    flushDatabaseWal();

    return res.json({ ok: true, id: dept.id, name: dept.name, isActive });
  });

  // Real PDF CISO Approval Form record from persisted governance request (never grants a role on upload)
  router.get('/admin/approval-form/:requestId.pdf', async (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('system_admin') && !ctx.roles.includes('security_manager') && !ctx.roles.includes('auditor')) {
      return res.status(403).json({ error: 'Not found.' });
    }
    const requestId = String(req.params.requestId ?? '');
    if (!RX.uuid.test(requestId)) {
      return res.status(400).json({ error: 'Invalid request ID.' });
    }

    const row = db
      .prepare(
        `SELECT r.id, r.requested_role, r.justification, r.status, r.created_at,
                u.full_name as requester_name,
                d.decided_at, d.reason as decision_reason, d.content_hash,
                a.full_name as approver_name,
                g.executed_by,
                e.full_name as executor_name
           FROM role_requests r
           JOIN users u ON u.id = r.requester_id
           LEFT JOIN role_request_decisions d ON d.request_id = r.id
           LEFT JOIN users a ON a.id = d.decider_id
           LEFT JOIN role_grants g ON g.request_id = r.id
           LEFT JOIN users e ON e.id = g.executed_by
          WHERE r.id = ?
          ORDER BY d.decided_at DESC
          LIMIT 1`
      )
      .get(requestId) as
      | {
          id: string;
          requested_role: string;
          justification: string;
          status: string;
          created_at: string;
          requester_name: string;
          decision_reason: string | null;
          content_hash: string | null;
          approver_name: string | null;
          executor_name: string | null;
        }
      | undefined;

    if (!row) {
      return res.status(404).json({ error: 'Approval request not found.' });
    }

    try {
      const formNumber = `APR-${row.id.slice(0, 8).toUpperCase()}`;
      const { buffer, sha256 } = await appServices.approvalFormService.generate({
        formNumber,
        requestType: 'Role Request',
        requesterName: row.requester_name,
        targetUserName: row.requester_name,
        requestedChange: `Assign role: ${row.requested_role}`,
        justification: row.justification,
        status: row.status,
        approverName: row.approver_name,
        executorName: row.executor_name,
        decisionReason: row.decision_reason,
        contentHash: row.content_hash ?? sha256Hex(`${row.id}:${row.requested_role}:${row.justification}`),
        createdAt: row.created_at,
      });

      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'approval_form_pdf_downloaded',
        targetType: 'role_request',
        targetId: row.id,
        outcome: 'success',
        reason: `Downloaded PDF approval form ${formNumber} (sha256:${sha256.slice(0, 12)}).`,
        ipHash: getClientIpHash(req),
      });

      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="TriageX-${formNumber}.pdf"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Approval-Form-SHA256', sha256);
      res.setHeader('Cache-Control', 'no-store');
      return res.send(buffer);
    } catch {
      return res.status(500).json({ error: 'Unable to generate approval record right now.' });
    }
  });

  // Isolated profile photo upload & serving router (Fix 6)
  router.use(
    appServices.avatarStorage.createRouter({
      requireAuth: (req, res) => requireAuth(req, res),
      appendAuditLog,
      getClientIpHash,
      checkRateLimit,
    })
  );

  router.use(
    '/secops',
    createSecOpsRouter({
      db,
      requireAuth: (req, res) => requireAuth(req, res),
      requireStepUp: (ctx, res) => requireStepUp(ctx as AuthSessionContext, res),
      getPolicyValue,
      appendAuditLog,
      getClientIpHash,
      verifyAuditHashChain,
    })
  );

  return router;
}
