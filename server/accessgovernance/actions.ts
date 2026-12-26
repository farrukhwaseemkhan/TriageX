import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type Request, type Response, type Router } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import type { RoleName } from '../../src/shared/types.ts';
import { RX } from '../../src/shared/validation.ts';
import {
  EVIDENCE_DIR,
  buildOtpAuthUri,
  checkRateLimit,
  generateTotpSecret,
  resolveEvidencePath,
  validateEvidenceUpload,
} from '../security.ts';
import QRCode from 'qrcode';
import {
  acceptInvitationSchema,
  adminExecuteGrantSchema,
  adminSendBackSchema,
  cisoAdminActionDecisionSchema,
  cisoRoleDecisionSchema,
  createAdminActionRequestSchema,
  createRoleRequestSchema,
  emergencyReviewSchema,
  emergencySuspendSchema,
  exhaustedChainDecisionSchema,
} from './schema.ts';
import { GovernanceError } from './policy.ts';
import { AccessGovernanceRepository } from './repository.ts';
import {
  AccessRequestService,
  CredentialInvitationService,
  RequestReminderScheduler,
  type GovernanceSideEffects,
} from './service.ts';

export interface AuthContextLike {
  sessionId: string;
  userId: string;
  roles: RoleName[];
  stepUpUntil: string | null;
}

export function createAccessGovernanceBundle(params: {
  db: DatabaseSync;
  fx: GovernanceSideEffects;
}) {
  const repo = new AccessGovernanceRepository(params.db);
  const invites = new CredentialInvitationService(params.db, repo, params.fx);
  const service = new AccessRequestService(params.db, repo, params.fx, invites);
  const scheduler = new RequestReminderScheduler(params.db, repo, params.fx);
  return { repo, invites, service, scheduler };
}

function handleError(res: Response, err: unknown) {
  if (err instanceof GovernanceError) {
    return res.status(err.status).json({ code: err.code, error: err.message });
  }
  const msg = err instanceof Error ? err.message : 'Unexpected governance error.';
  if (msg.includes('idx_role_requests_one_open') || msg.includes('UNIQUE constraint failed: role_requests.requester_id')) {
    return res.status(409).json({
      code: 'OPEN_REQUEST_EXISTS',
      error: 'You already have an open role request. Cancel or wait for it to finish before submitting another.',
    });
  }
  if (msg.includes('Separation of duties') || msg.includes('Database policy violation')) {
    return res.status(403).json({ code: 'DB_POLICY_BLOCKED', error: msg });
  }
  console.error('[AccessGovernance Error]', msg);
  return res.status(500).json({ error: 'Unable to complete the access governance action.' });
}

function deriveStepUpVerifiedAt(stepUpUntil: string | null): string | null {
  if (!stepUpUntil) return null;
  const endMs = Date.parse(stepUpUntil);
  if (Number.isNaN(endMs) || endMs <= Date.now()) return null;
  return new Date(endMs - 5 * 60_000).toISOString();
}

export function mountAccessGovernanceRoutes(params: {
  router: Router;
  db: DatabaseSync;
  bundle: ReturnType<typeof createAccessGovernanceBundle>;
  requireAuth: (req: Request, res: Response) => AuthContextLike | null;
  getClientIpHash: (req: Request) => string;
}): void {
  const { router, db, bundle, requireAuth, getClientIpHash } = params;
  const { repo, service, invites, scheduler } = bundle;

  // Read-only metadata for forms & policies
  router.get('/governance/meta', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const nowIso = new Date().toISOString();
    return res.json({
      teams: repo.listTeams(),
      severityLevelPolicy: repo.listSeverityLevelPolicy(),
      coolingOff: repo.listCoolingOffForUser(ctx.userId, nowIso),
      policies: {
        coolingOffDays: repo.getPolicyValue<number>('gov_cooling_off_days', 30),
        approvalValidityDays: repo.getPolicyValue<number>('gov_approval_validity_days', 7),
        reminderBusinessDays: repo.getPolicyValue<number>('gov_reminder_business_days', 3),
        escalateDays: repo.getPolicyValue<number>('gov_escalate_days', 7),
        expireDays: repo.getPolicyValue<number>('gov_expire_days', 14),
        emergencySuspendEnabled: repo.getPolicyValue<boolean>('gov_emergency_suspend_enabled', true),
        signedApprovalDocEnabled: repo.getPolicyValue<boolean>('gov_signed_approval_doc_enabled', true),
        dualControlEnforced: repo.getPolicyValue<boolean>('gov_dual_control_enforced', true),
      },
    });
  });

  // Upload optional supporting file or signed approval doc through the existing file guard
  router.post('/governance/attachments', express.json({ limit: '15mb' }), (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;

    const purpose = req.body?.purpose === 'signed_approval_doc' ? 'signed_approval_doc' : 'justification';
    if (purpose === 'signed_approval_doc') {
      if (!ctx.roles.includes('security_manager') && !ctx.roles.includes('executive')) {
        return res.status(403).json({ error: 'Only CISO or Executive may attach an approval document.' });
      }
      if (!repo.getPolicyValue<boolean>('gov_signed_approval_doc_enabled', true)) {
        return res.status(400).json({ error: 'Signed approval document attachment is disabled in policy settings.' });
      }
    }

    const originalName = String(req.body?.originalName ?? '');
    const mimeType = String(req.body?.mimeType ?? '');
    const contentBase64 = String(req.body?.contentBase64 ?? '');
    if (!originalName || !contentBase64) {
      return res.status(400).json({ error: 'File name and content are required.' });
    }

    let buffer: Buffer;
    try {
      buffer = Buffer.from(contentBase64, 'base64');
    } catch {
      return res.status(400).json({ error: 'Invalid base64 file payload.' });
    }

    const allowedExt = repo.getPolicyValue<string[]>('evidence_allowed_types', ['pdf', 'png', 'jpg', 'jpeg', 'txt']);
    const maxMb = repo.getPolicyValue<number>('evidence_max_mb', 10);
    const check = validateEvidenceUpload({
      originalName,
      mimeType,
      buffer,
      allowedExtensions: allowedExt,
      maxBytes: maxMb * 1024 * 1024,
    });
    if (!check.ok) {
      return res.status(400).json({ error: check.message });
    }

    const id = crypto.randomUUID();
    const storageName = `${id}.${check.ext}`;
    const safePath = resolveEvidencePath(storageName);
    fs.writeFileSync(safePath, buffer);
    const nowIso = new Date().toISOString();

    db.prepare(
      `INSERT INTO role_request_attachments (id, request_id, uploader_id, purpose, original_name, storage_name, mime, size_bytes, sha256, uploaded_at)
       VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, ctx.userId, purpose, check.safeOriginalName, storageName, mimeType || 'application/octet-stream', buffer.length, check.sha256, nowIso);

    return res.status(201).json({
      id,
      purpose,
      originalName: check.safeOriginalName,
      sizeBytes: buffer.length,
      sha256: check.sha256,
      uploadedAt: nowIso,
    });
  });

  // Safe download for governance attachments (owner, CISO, Exec, Auditor, SysAdmin)
  router.get('/governance/attachments/:id', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Attachment not found.' });
    const row = db
      .prepare('SELECT * FROM role_request_attachments WHERE id = ? LIMIT 1')
      .get(req.params.id) as Record<string, unknown> | undefined;
    if (!row) return res.status(404).json({ error: 'Attachment not found.' });

    const isOwner = String(row.uploader_id) === ctx.userId;
    const isReviewer = ctx.roles.some((r) => ['security_manager', 'executive', 'auditor', 'system_admin'].includes(r));
    if (!isOwner && !isReviewer) {
      return res.status(404).json({ error: 'Attachment not found.' });
    }

    const safePath = resolveEvidencePath(String(row.storage_name));
    if (!fs.existsSync(safePath) || !path.resolve(safePath).startsWith(path.resolve(EVIDENCE_DIR) + path.sep)) {
      return res.status(404).json({ error: 'Attachment file unavailable.' });
    }
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Disposition', `attachment; filename="${String(row.original_name).replace(/[^A-Za-z0-9._ -]/g, '_')}"`);
    return res.sendFile(safePath);
  });

  // Requester: list own requests + decisions + cooling-off
  router.get('/governance/requests/mine', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const nowIso = new Date().toISOString();
    const requests = repo
      .queryRoleRequests('WHERE rr.requester_id = ? ORDER BY rr.created_at DESC', [ctx.userId])
      .map((r) => ({
        ...r.toJSON(),
        decisions: repo.listDecisionsForRequest(r.id).map((d) => d.toJSON()),
        attachments: repo.listAttachmentsForRequest(r.id),
      }));
    return res.json({
      requests,
      coolingOff: repo.listCoolingOffForUser(ctx.userId, nowIso),
    });
  });

  // Requester: submit new role request (or resubmit in chain)
  router.post('/governance/requests', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const rl = checkRateLimit(`gov_req:${ctx.userId}`, 10, 60 * 60_000);
    if (!rl.allowed) {
      return res.status(429).json({ error: `Too many requests. Wait ${rl.retryAfterSec} seconds.` });
    }
    const parsed = createRoleRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid role request.' });
    }
    try {
      const created = service.submitRoleRequest({
        requesterId: ctx.userId,
        ...parsed.data,
        ipHash: getClientIpHash(req),
      });
      return res.status(201).json({ request: created.toJSON() });
    } catch (err) {
      return handleError(res, err);
    }
  });

  // Requester: cancel open request
  router.post('/governance/requests/:id/cancel', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Request not found.' });
    try {
      const updated = service.cancelRoleRequest({ requestId: req.params.id, actorId: ctx.userId });
      return res.json({ request: updated.toJSON() });
    } catch (err) {
      return handleError(res, err);
    }
  });

  // Printable decision record (authenticated requester, CISO, Executive, SysAdmin, Auditor)
  router.get('/governance/requests/:id/printable', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Request not found.' });
    try {
      const record = service.getPrintableDecisionRecord(req.params.id);
      const isOwner = record.request.requesterId === ctx.userId;
      const isAuthorized = ctx.roles.some((r) => ['security_manager', 'executive', 'system_admin', 'auditor'].includes(r));
      if (!isOwner && !isAuthorized) {
        return res.status(404).json({ error: 'Request not found.' });
      }
      return res.json(record);
    } catch (err) {
      return handleError(res, err);
    }
  });

  // CISO (or Executive for CISO-initiated / escalated requests): Inbox
  router.get('/governance/ciso/inbox', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('security_manager') && !ctx.roles.includes('executive')) {
      return res.status(403).json({ error: 'Security Manager / CISO or Executive role required.' });
    }
    const roleRequests = repo.queryRoleRequests('ORDER BY rr.created_at DESC').map((r) => ({
      ...r.toJSON(),
      decisions: repo.listDecisionsForRequest(r.id).map((d) => d.toJSON()),
      attachments: repo.listAttachmentsForRequest(r.id),
      earlierChainAttempts: repo
        .queryRoleRequests('WHERE rr.chain_id = ? AND rr.id != ? ORDER BY rr.attempt_number ASC', [r.chainId, r.id])
        .map((prev) => ({
          id: prev.id,
          attemptNumber: prev.attemptNumber,
          status: prev.status,
          decisions: repo.listDecisionsForRequest(prev.id).map((d) => d.toJSON()),
        })),
    }));
    const adminActions = repo.queryAdminActionRequests('ORDER BY r.created_at DESC').map((a) => ({
      ...a.toJSON(),
      approvals: repo.listApprovalsForAdminAction(a.id).map((ap) => ap.toJSON()),
    }));
    return res.json({ roleRequests, adminActions });
  });

  // CISO / Executive: decide role request (step-up required!)
  router.post('/governance/ciso/requests/:id/decide', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Request not found.' });
    const parsed = cisoRoleDecisionSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid decision.' });
    }
    try {
      const result = service.decideRoleRequest({
        requestId: req.params.id,
        actorId: ctx.userId,
        actorRoles: ctx.roles,
        ...parsed.data,
        stepUpVerifiedAt: deriveStepUpVerifiedAt(ctx.stepUpUntil),
        ipHash: getClientIpHash(req),
      });
      return res.json({
        request: result.request.toJSON(),
        decision: result.decision.toJSON(),
      });
    } catch (err) {
      return handleError(res, err);
    }
  });

  // CISO: decide exhausted chain (after 3 rejections)
  router.post('/governance/ciso/requests/:id/exhausted-decide', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Request not found.' });
    const parsed = exhaustedChainDecisionSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid decision.' });
    }
    try {
      const result = service.decideExhaustedChain({
        requestId: req.params.id,
        actorId: ctx.userId,
        actorRoles: ctx.roles,
        ...parsed.data,
        stepUpVerifiedAt: deriveStepUpVerifiedAt(ctx.stepUpUntil),
        ipHash: getClientIpHash(req),
      });
      return res.json({
        request: result.request.toJSON(),
        decision: result.decision.toJSON(),
      });
    } catch (err) {
      return handleError(res, err);
    }
  });

  // CISO: approve or deny AdminActionRequest
  router.post('/governance/ciso/admin-actions/:id/decide', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Admin action not found.' });
    const parsed = cisoAdminActionDecisionSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid decision.' });
    }
    try {
      const result = service.decideAdminAction({
        requestId: req.params.id,
        actorId: ctx.userId,
        actorRoles: ctx.roles,
        ...parsed.data,
        stepUpVerifiedAt: deriveStepUpVerifiedAt(ctx.stepUpUntil),
        ipHash: getClientIpHash(req),
      });
      return res.json({
        request: result.request.toJSON(),
        approval: result.approval.toJSON(),
      });
    } catch (err) {
      return handleError(res, err);
    }
  });

  // CISO: review emergency suspension exception within 24h
  router.post('/governance/ciso/emergency/:id/review', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Emergency record not found.' });
    const parsed = emergencyReviewSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid review.' });
    }
    try {
      const updated = service.reviewEmergencySuspension({
        requestId: req.params.id,
        actorId: ctx.userId,
        actorRoles: ctx.roles,
        ...parsed.data,
        stepUpVerifiedAt: deriveStepUpVerifiedAt(ctx.stepUpUntil),
        ipHash: getClientIpHash(req),
      });
      return res.json({ request: updated.toJSON() });
    } catch (err) {
      return handleError(res, err);
    }
  });

  // System Admin: approved grants queue + admin actions queue + team members
  router.get('/governance/admin/queues', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('system_admin')) {
      return res.status(403).json({ error: 'System Administrator permission required.' });
    }
    const approvedRequests = repo
      .queryRoleRequests("WHERE rr.status IN ('approved','sent_back') ORDER BY rr.updated_at DESC")
      .map((r) => ({
        ...r.toJSON(),
        decisions: repo.listDecisionsForRequest(r.id).map((d) => d.toJSON()),
      }));
    const adminActions = repo.queryAdminActionRequests('ORDER BY r.created_at DESC').map((a) => ({
      ...a.toJSON(),
      approvals: repo.listApprovalsForAdminAction(a.id).map((ap) => ap.toJSON()),
    }));
    return res.json({
      approvedRequests,
      adminActions,
      teamMembers: repo.listTeamMembers(),
      recentGrants: repo.listGrants().slice(0, 30).map((g) => g.toJSON()),
    });
  });

  // System Admin: execute approved role grant exactly as approved
  router.post('/governance/admin/requests/:id/execute', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Request not found.' });
    const parsed = adminExecuteGrantSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid execute payload.' });
    }
    try {
      const result = service.executeGrant({
        requestId: req.params.id,
        approvalId: parsed.data.approvalId,
        actorId: ctx.userId,
        actorRoles: ctx.roles,
        requestedPayload: {
          role: parsed.data.role,
          teamId: parsed.data.teamId,
          level: parsed.data.level,
        },
        ipHash: getClientIpHash(req),
      });
      return res.json({ grant: result.grant.toJSON(), request: result.request.toJSON() });
    } catch (err) {
      return handleError(res, err);
    }
  });

  // System Admin: send approved request back to CISO with reason
  router.post('/governance/admin/requests/:id/send-back', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Request not found.' });
    const parsed = adminSendBackSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Reason required.' });
    }
    try {
      const updated = service.sendBackToCiso({
        requestId: req.params.id,
        actorId: ctx.userId,
        actorRoles: ctx.roles,
        reason: parsed.data.reason,
        ipHash: getClientIpHash(req),
      });
      return res.json({ request: updated.toJSON() });
    } catch (err) {
      return handleError(res, err);
    }
  });

  // System Admin: propose sensitive AdminActionRequest
  router.post('/governance/admin/actions', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const parsed = createAdminActionRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid admin action request.' });
    }
    try {
      const created = service.proposeAdminAction({
        requesterId: ctx.userId,
        requesterRoles: ctx.roles,
        ...parsed.data,
        ipHash: getClientIpHash(req),
      });
      return res.status(201).json({ request: created.toJSON() });
    } catch (err) {
      return handleError(res, err);
    }
  });

  // System Admin: execute approved AdminActionRequest
  router.post('/governance/admin/actions/:id/execute', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!RX.uuid.test(req.params.id)) return res.status(404).json({ error: 'Action not found.' });
    const approvalId = String(req.body?.approvalId ?? '');
    if (!RX.uuid.test(approvalId)) return res.status(400).json({ error: 'Valid approvalId is required.' });
    try {
      const result = service.executeAdminAction({
        requestId: req.params.id,
        approvalId,
        actorId: ctx.userId,
        actorRoles: ctx.roles,
        ipHash: getClientIpHash(req),
      });
      return res.json({
        request: result.request.toJSON(),
        outcome: result.outcome,
        invitation: result.invitation,
      });
    } catch (err) {
      return handleError(res, err);
    }
  });

  // System Admin: emergency suspension exception (suspend only, reversible, 24h CISO review)
  router.post('/governance/admin/emergency-suspend', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const parsed = emergencySuspendSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid emergency suspension request.' });
    }
    try {
      const created = service.emergencySuspend({
        targetUserId: parsed.data.targetUserId,
        actorId: ctx.userId,
        actorRoles: ctx.roles,
        reason: parsed.data.reason,
        ipHash: getClientIpHash(req),
      });
      return res.status(201).json({ request: created.toJSON() });
    } catch (err) {
      return handleError(res, err);
    }
  });

  // Manual reminder scheduler trigger (System Admin / CISO / Executive)
  router.post('/governance/reminders/run', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.some((r) => ['system_admin', 'security_manager', 'executive'].includes(r))) {
      return res.status(403).json({ error: 'Authorized governance role required.' });
    }
    return res.json(scheduler.runTick());
  });

  // Auditor: read-only, PII-minimized governance history
  router.get('/governance/auditor/history', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('auditor') && !ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Auditor or Security Manager / CISO permission required.' });
    }
    return res.json(service.getAuditorHistory());
  });

  // Public single-use 24-hour credential activation endpoints (zero admin-known passwords)
  router.get('/invitations/inspect', async (req, res) => {
    const token = String(req.query.token ?? '').trim();
    if (!token || token.length < 20) return res.status(400).json({ error: 'Invalid invitation token.' });
    try {
      const info = invites.inspectInvitation(token);
      let mfaSetup: { secret: string; qrDataUrl: string } | null = null;
      if (info.requiresMfa) {
        const secret = generateTotpSecret();
        const uri = buildOtpAuthUri(info.email, secret);
        const qrDataUrl = await QRCode.toDataURL(uri);
        mfaSetup = { secret, qrDataUrl };
      }
      return res.json({ invitation: info, mfaSetup });
    } catch (err) {
      return handleError(res, err);
    }
  });

  router.post('/invitations/accept', (req, res) => {
    const parsed = acceptInvitationSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid activation payload.' });
    }
    try {
      const result = invites.acceptInvitation(parsed.data);
      return res.json(result);
    } catch (err) {
      return handleError(res, err);
    }
  });
}
