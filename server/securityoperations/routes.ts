import crypto from 'node:crypto';
import express, { type Request, type Response, type Router } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import type { RoleName } from '../../src/shared/types.ts';
import { canUserAccessIncidentStrict, canViewForensicsRecords } from '../access_control.ts';
import { computeSha256, getRegisteredKeyIds } from './crypto.ts';
import {
  AuditAnchoringService,
  ForensicsEngine,
  JobRiskClassifier,
  MetricsAndRiskService,
  PentestEngine,
  ScopeGuard,
  SignedJobEnvelope,
  SocPipeline,
  VulnerabilityEngine,
  decryptField,
  encryptField,
} from './service.ts';

export interface SecOpsAuthCtx {
  userId: string;
  roles: RoleName[];
  stepUpUntil: string | null;
  user: { id: string; fullName: string; email: string };
}

export interface SecOpsRouterDeps {
  db: DatabaseSync;
  requireAuth: (req: Request, res: Response) => SecOpsAuthCtx | null;
  requireStepUp: (ctx: SecOpsAuthCtx, res: Response) => boolean;
  getPolicyValue: <T>(key: string, fallback: T) => T;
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
  verifyAuditHashChain: () => { valid: boolean; totalEntries: number; brokenAtId: number | null };
}

function hasAny(roles: RoleName[], allowed: RoleName[]): boolean {
  return roles.some((r) => allowed.includes(r));
}

export function createSecOpsRouter(deps: SecOpsRouterDeps): Router {
  const router = express.Router();
  const { db, requireAuth, requireStepUp, getPolicyValue, appendAuditLog, getClientIpHash, verifyAuditHashChain } = deps;
  const scopeGuard = new ScopeGuard(db);
  const anchoring = new AuditAnchoringService(db);
  const metrics = new MetricsAndRiskService(db);
  const envelopeSecret = process.env.CIMS_JOB_ENVELOPE_SECRET || crypto.randomBytes(32).toString('hex');
  const envSigner = new SignedJobEnvelope(envelopeSecret);

  const SECOPS_READ_ROLES: RoleName[] = ['security_analyst', 'security_manager', 'incident_response', 'it_admin', 'auditor', 'executive'];
  const SOC_WRITE_ROLES: RoleName[] = ['security_analyst', 'security_manager'];
  const FORENSICS_ROLES: RoleName[] = ['security_analyst', 'security_manager', 'incident_response', 'auditor'];
  const PENTEST_ROLES: RoleName[] = ['security_analyst', 'security_manager', 'it_admin', 'auditor'];
  const KILL_SWITCH_ROLES: RoleName[] = ['security_manager', 'it_admin', 'system_admin'];

  // ── Status & Exercise Mode Flag ──
  router.get('/status', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const exerciseActive = Boolean(
      db.prepare("SELECT id FROM exercise_runs WHERE status = 'active' LIMIT 1").get()
    );
    const killSwitchAll = Boolean(getPolicyValue<boolean>('secops_kill_switch_all', false));
    const labModeOnly = Boolean(getPolicyValue<boolean>('secops_lab_mode_only', true));
    const maintenanceReadOnly = Boolean(getPolicyValue<boolean>('maintenance_read_only', false));
    return res.json({ exerciseActive, killSwitchAll, labModeOnly, maintenanceReadOnly });
  });

  // ── PROMPT 20: Assets, Scan Profiles, Service Jobs & Kill Switch ──
  router.get('/assets', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, SECOPS_READ_ROLES)) return res.status(403).json({ error: 'Access denied.' });
    const assets = db
      .prepare(
        `SELECT a.id, a.name, a.asset_type as assetType, a.hostname, a.ip_address as ipAddress,
                a.environment, a.criticality, a.data_sensitivity as dataSensitivity, a.exposure,
                a.status, a.is_sample as isSample,
                (SELECT COUNT(*) FROM secops_authorized_targets t WHERE t.asset_id = a.id AND t.revoked_at IS NULL) as authCount
         FROM secops_assets a ORDER BY a.criticality DESC, a.name ASC`
      )
      .all();
    const profiles = db
      .prepare(
        `SELECT id, name, tool_name as toolName, risk_class as riskClass, description, rate_limit_per_min as rateLimitPerMin, timeout_sec as timeoutSec
         FROM secops_scan_profiles WHERE is_active = 1 ORDER BY name ASC`
      )
      .all();
    const jobs = db
      .prepare(
        `SELECT j.id, j.job_type as jobType, j.risk_class as riskClass, p.name as profileName,
                j.target_asset_ids_json as targetAssetIdsJson, j.reason, j.status,
                j.window_start as windowStart, j.window_end as windowEnd,
                u.full_name as requestedByName, a.full_name as approvedByName,
                j.refusal_reason as refusalReason, j.is_sample as isSample, j.created_at as createdAt
         FROM secops_service_jobs j
         JOIN secops_scan_profiles p ON p.id = j.profile_id
         JOIN users u ON u.id = j.requested_by
         LEFT JOIN users a ON a.id = j.approved_by
         ORDER BY j.created_at DESC LIMIT 30`
      )
      .all();
    return res.json({ assets, profiles, jobs });
  });

  const createJobSchema = z
    .object({
      jobType: z.string().min(2).max(50),
      profileId: z.string().min(2).max(80),
      targetAssetIds: z.array(z.string().min(2).max(80)).min(1).max(16),
      reason: z.string().min(10).max(500),
    })
    .strict();

  router.post('/jobs', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, ['security_analyst', 'security_manager', 'it_admin'])) {
      return res.status(403).json({ error: 'Only Security Analyst, CISO, or IT Administrator can request service jobs.' });
    }
    if (getPolicyValue<boolean>('secops_kill_switch_all', false)) {
      return res.status(409).json({ error: 'Global security-service kill switch is active. New jobs cannot start.' });
    }
    const parsed = createJobSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid job payload.' });

    const riskClass = JobRiskClassifier.classify(parsed.data.jobType);
    if (riskClass === 'prohibited') {
      appendAuditLog({
        actorId: ctx.userId,
        actorType: 'user',
        action: 'secops_prohibited_job_refused',
        targetType: 'service_job',
        targetId: parsed.data.jobType,
        outcome: 'denied',
        reason: 'Prohibited intrusive job class refused.',
        ipHash: getClientIpHash(req),
      });
      return res.status(400).json({ error: 'Prohibited intrusive job type is never allowed in this platform.' });
    }

    const labModeOnly = Boolean(getPolicyValue<boolean>('secops_lab_mode_only', true));
    for (const assetId of parsed.data.targetAssetIds) {
      const check = scopeGuard.validateTarget({ assetId, profileId: parsed.data.profileId, labModeOnly });
      if (!check.ok) {
        return res.status(400).json({ error: check.reason });
      }
    }

    const now = new Date();
    const jobId = crypto.randomUUID();
    const needsApproval = riskClass === 'low' || riskClass === 'medium';
    const status = needsApproval ? 'requested' : 'approved';
    const windowStart = now.toISOString();
    const windowEnd = new Date(now.getTime() + 2 * 60 * 60_000).toISOString();

    db.prepare(
      `INSERT INTO secops_service_jobs (id, job_type, risk_class, profile_id, target_asset_ids_json, reason, window_start, window_end, status, requested_by, approved_by, approved_at, is_sample, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
    ).run(
      jobId,
      parsed.data.jobType,
      riskClass,
      parsed.data.profileId,
      JSON.stringify(parsed.data.targetAssetIds),
      parsed.data.reason,
      windowStart,
      windowEnd,
      status,
      ctx.userId,
      needsApproval ? null : ctx.userId,
      needsApproval ? null : windowStart,
      windowStart,
      windowStart
    );

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'secops_job_requested',
      targetType: 'service_job',
      targetId: jobId,
      outcome: 'success',
      reason: `${parsed.data.jobType} (${riskClass}) — ${parsed.data.reason}`,
      ipHash: getClientIpHash(req),
    });

    return res.status(201).json({ id: jobId, status, riskClass, needsApproval });
  });

  router.post('/jobs/:id/approve-and-run-simulated', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'CISO approval required to authorize and run scan jobs.' });
    }
    if (!requireStepUp(ctx, res)) return;
    if (getPolicyValue<boolean>('secops_kill_switch_all', false)) {
      return res.status(409).json({ error: 'Kill switch active — jobs are paused.' });
    }

    const job = db
      .prepare('SELECT id, job_type, profile_id, target_asset_ids_json, requested_by, status FROM secops_service_jobs WHERE id = ? LIMIT 1')
      .get(req.params.id) as
      | { id: string; job_type: string; profile_id: string; target_asset_ids_json: string; requested_by: string; status: string }
      | undefined;
    if (!job) return res.status(404).json({ error: 'Job not found.' });
    if (job.requested_by === ctx.userId) {
      return res.status(403).json({ error: 'Separation of duties: you cannot approve a job you requested.' });
    }
    if (!['requested', 'approved'].includes(job.status)) {
      return res.status(409).json({ error: `Cannot run job in status "${job.status}".` });
    }

    const now = new Date();
    const nowIso = now.toISOString();
    const expiresAt = new Date(now.getTime() + 5 * 60_000).toISOString();
    const targets = JSON.parse(job.target_asset_ids_json) as string[];
    const signed = envSigner.sign({
      jobId: job.id,
      profileId: job.profile_id,
      targetAssetIds: targets,
      allowedArgs: ['--safe-only'],
      expiresAt,
    });
    const verify = envSigner.verify({
      canonicalPayload: signed.canonicalPayload,
      signature: signed.signature,
      expectedSignatureHash: signed.signatureHash,
      nowIso,
      usedAt: null,
    });
    if (!verify.ok) return res.status(409).json({ error: verify.reason });

    db.prepare(
      `INSERT INTO secops_job_envelopes (id, job_id, nonce, signature_hash, payload_json, expires_at, used_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(crypto.randomUUID(), job.id, signed.nonce, signed.signatureHash, signed.canonicalPayload, expiresAt, nowIso, nowIso);

    const summary = {
      simulated: true,
      note: 'SimulatedScannerAdapter output (no real network packets sent).',
      targetsChecked: targets.length,
      openServicesFound: 2,
      tlsWarning: job.job_type === 'tls_check' ? 1 : 0,
    };
    const rawHash = computeSha256(JSON.stringify(summary));
    db.prepare(
      `INSERT INTO secops_job_results (id, job_id, tool_name, tool_version, raw_output_hash, parsed_summary_json, observation_count, exit_status, simulated, created_at)
       VALUES (?, ?, 'SimulatedScannerAdapter', '1.0-lab', ?, ?, 2, 'ok', 1, ?)`
    ).run(crypto.randomUUID(), job.id, rawHash, JSON.stringify(summary), nowIso);
    db.prepare(
      `UPDATE secops_service_jobs SET status = 'succeeded', approved_by = ?, approved_at = ?, updated_at = ? WHERE id = ?`
    ).run(ctx.userId, nowIso, nowIso, job.id);

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'secops_job_approved_and_simulated',
      targetType: 'service_job',
      targetId: job.id,
      outcome: 'success',
      reason: 'Approved with step-up verification; simulated adapter result saved.',
      ipHash: getClientIpHash(req),
    });

    return res.json({ ok: true, simulated: true, summary });
  });

  router.post('/kill-switch', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, KILL_SWITCH_ROLES)) {
      return res.status(403).json({ error: 'CISO, IT Administrator, or System Administrator required.' });
    }
    if (!requireStepUp(ctx, res)) return;
    const action = req.body?.action === 'resume' ? 'resume' : 'stop';
    const reason = String(req.body?.reason ?? '').trim();
    if (reason.length < 10) return res.status(400).json({ error: 'Provide a reason of at least 10 characters.' });
    if (action === 'resume' && !ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Only the CISO may resume services after a kill switch stop.' });
    }

    const nowIso = new Date().toISOString();
    db.prepare(
      `INSERT INTO policy_settings (key, value_json, updated_at, updated_by)
       VALUES ('secops_kill_switch_all', ?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by`
    ).run(JSON.stringify(action === 'stop'), nowIso, ctx.userId);
    db.prepare(
      `INSERT INTO secops_kill_switch_events (id, scope, target_ref, action, actor_id, reason, created_at)
       VALUES (?, 'all', 'all_security_services', ?, ?, ?, ?)`
    ).run(crypto.randomUUID(), action, ctx.userId, reason, nowIso);
    if (action === 'stop') {
      db.prepare("UPDATE secops_service_jobs SET status = 'cancelled', refusal_reason = ?, updated_at = ? WHERE status IN ('requested','approved','queued','running')").run(
        'Stopped by emergency kill switch.',
        nowIso
      );
    }
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: action === 'stop' ? 'secops_kill_switch_engaged' : 'secops_kill_switch_resumed',
      targetType: 'service_kill_switch',
      targetId: 'all',
      outcome: 'success',
      reason,
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true, killSwitchAll: action === 'stop' });
  });

  // ── PROMPT 21: SOC Alerts, Rules & Shift Handovers ──
  router.get('/soc', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, ['security_analyst', 'security_manager', 'incident_response', 'auditor'])) {
      return res.status(403).json({ error: 'SOC access denied for your role.' });
    }
    const alerts = db
      .prepare(
        `SELECT id, rule_id as ruleId, title, correlation_group_id as correlationGroupId, priority, severity, status,
                host, user_name as userName, indicator, attack_tactic as attackTactic, occurrence_count as occurrenceCount,
                planned_activity as plannedActivity, planned_ref as plannedRef, incident_id as incidentId,
                triage_reason as triageReason, first_seen as firstSeen, last_seen as lastSeen, is_sample as isSample
         FROM soc_alerts ORDER BY priority DESC, last_seen DESC LIMIT 100`
      )
      .all();
    const rules = db
      .prepare(
        `SELECT id, rule_key as ruleKey, name, version, attack_tactic as attackTactic, attack_technique as attackTechnique,
                severity, confidence, status, last_test_passed as lastTestPassed,
                true_positive_count as truePositiveCount, false_positive_count as falsePositiveCount
         FROM soc_detection_rules ORDER BY rule_key ASC`
      )
      .all();
    const handovers = db
      .prepare(
        `SELECT h.id, h.shift_label as shiftLabel, h.summary, h.open_critical_count as openCriticalCount,
                u.full_name as authorName, h.created_at as createdAt
         FROM soc_shift_handovers h JOIN users u ON u.id = h.author_id
         ORDER BY h.created_at DESC LIMIT 10`
      )
      .all();
    return res.json({ alerts, rules, handovers });
  });

  router.post('/soc/alerts/:id/triage', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, SOC_WRITE_ROLES)) return res.status(403).json({ error: 'Security Analyst or CISO required.' });
    const status = String(req.body?.status ?? '');
    const reason = String(req.body?.reason ?? '').trim();
    if (!['triaged', 'true_positive', 'false_positive', 'benign', 'closed'].includes(status)) {
      return res.status(400).json({ error: 'Invalid triage status.' });
    }
    if (status === 'false_positive' && reason.length < 10) {
      return res.status(400).json({ error: 'Provide a reason (10+ chars) when marking an alert as false positive.' });
    }
    const alert = db.prepare('SELECT id, rule_id FROM soc_alerts WHERE id = ? LIMIT 1').get(req.params.id) as
      | { id: string; rule_id: string | null }
      | undefined;
    if (!alert) return res.status(404).json({ error: 'Alert not found.' });
    const nowIso = new Date().toISOString();
    db.prepare(
      'UPDATE soc_alerts SET status = ?, triage_reason = ?, triaged_by = ?, triaged_at = ? WHERE id = ?'
    ).run(status, reason || `Marked ${status}`, ctx.userId, nowIso, alert.id);
    if (alert.rule_id && status === 'true_positive') {
      db.prepare('UPDATE soc_detection_rules SET true_positive_count = true_positive_count + 1 WHERE id = ?').run(alert.rule_id);
    } else if (alert.rule_id && status === 'false_positive') {
      db.prepare('UPDATE soc_detection_rules SET false_positive_count = false_positive_count + 1 WHERE id = ?').run(alert.rule_id);
    }
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'soc_alert_triaged',
      targetType: 'soc_alert',
      targetId: alert.id,
      outcome: 'success',
      reason: `${status} — ${reason || 'triaged'}`,
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true });
  });

  router.post('/soc/rules/:id/test', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, SOC_WRITE_ROLES)) return res.status(403).json({ error: 'Forbidden.' });
    const rule = db
      .prepare('SELECT id, definition_json, test_cases_json FROM soc_detection_rules WHERE id = ? LIMIT 1')
      .get(req.params.id) as { id: string; definition_json: string; test_cases_json: string } | undefined;
    if (!rule) return res.status(404).json({ error: 'Rule not found.' });
    const definition = JSON.parse(rule.definition_json) as { matchEventType: string };
    const cases = JSON.parse(rule.test_cases_json) as {
      mustMatch: Array<{ eventType: string; host: string }>;
      mustNotMatch: Array<{ eventType: string; host: string }>;
    };
    const result = SocPipeline.testRule({ definition, ...cases });
    db.prepare('UPDATE soc_detection_rules SET last_test_passed = ?, updated_at = ? WHERE id = ?').run(
      result.passed ? 1 : 0,
      new Date().toISOString(),
      rule.id
    );
    return res.json(result);
  });

  // ── PROMPT 22: Vulnerabilities & Findings ──
  router.get('/vulnerabilities', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, SECOPS_READ_ROLES)) return res.status(403).json({ error: 'Access denied.' });
    const observations = db
      .prepare(
        `SELECT o.id, a.name as assetName, o.port, o.protocol, o.state, o.service_name as serviceName,
                o.product, o.version, o.tls_status as tlsStatus, o.change_type as changeType, o.is_sample as isSample
         FROM vuln_service_observations o JOIN secops_assets a ON a.id = o.asset_id
         ORDER BY o.last_seen DESC`
      )
      .all();
    const findings = db
      .prepare(
        `SELECT f.id, a.name as assetName, f.port, f.cve_id as cveId, c.title, c.cvss_score as cvssScore,
                c.epss_score as epssScore, c.known_exploited as knownExploited, f.confidence, f.status,
                f.risk_score as riskScore, f.compensating_control_note as compensatingControlNote,
                f.due_at as dueAt, f.is_sample as isSample
         FROM vuln_findings f
         JOIN secops_assets a ON a.id = f.asset_id
         JOIN vuln_catalog c ON c.cve_id = f.cve_id
         ORDER BY f.risk_score DESC`
      )
      .all();
    return res.json({ observations, findings });
  });

  router.post('/vulnerabilities/:id/status', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, ['security_analyst', 'security_manager', 'it_admin'])) {
      return res.status(403).json({ error: 'Forbidden.' });
    }
    const nextStatus = String(req.body?.status ?? '');
    const reason = String(req.body?.reason ?? '').trim();
    if (!['open', 'confirmed', 'in_remediation', 'fixed_pending_verification', 'verified_fixed', 'reopened', 'risk_accepted'].includes(nextStatus)) {
      return res.status(400).json({ error: 'Invalid finding status.' });
    }
    if (reason.length < 10) return res.status(400).json({ error: 'Provide a reason of at least 10 characters.' });
    if (nextStatus === 'risk_accepted') {
      if (!ctx.roles.includes('security_manager')) return res.status(403).json({ error: 'Only the CISO may accept vulnerability risk.' });
      if (!requireStepUp(ctx, res)) return;
    }

    const row = db.prepare('SELECT id, status FROM vuln_findings WHERE id = ? LIMIT 1').get(req.params.id) as
      | { id: string; status: string }
      | undefined;
    if (!row) return res.status(404).json({ error: 'Finding not found.' });

    const nowIso = new Date().toISOString();
    const acceptExp = nextStatus === 'risk_accepted' ? new Date(Date.now() + 90 * 86_400_000).toISOString() : null;
    db.prepare(
      `UPDATE vuln_findings SET status = ?, risk_accept_reason = COALESCE(?, risk_accept_reason),
       risk_accept_expires_at = COALESCE(?, risk_accept_expires_at), risk_approved_by = COALESCE(?, risk_approved_by),
       updated_at = ? WHERE id = ?`
    ).run(
      nextStatus,
      nextStatus === 'risk_accepted' ? reason : null,
      acceptExp,
      nextStatus === 'risk_accepted' ? ctx.userId : null,
      nowIso,
      row.id
    );
    db.prepare(
      `INSERT INTO vuln_finding_history (id, finding_id, actor_id, from_status, to_status, reason, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(crypto.randomUUID(), row.id, ctx.userId, row.status, nextStatus, reason, nowIso);

    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'vuln_finding_updated',
      targetType: 'vuln_finding',
      targetId: row.id,
      outcome: 'success',
      reason: `${row.status} -> ${nextStatus}: ${reason}`,
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true });
  });

  // ── PROMPT 23: Digital Forensics (Unit 8 scoped) ──
  router.get('/forensics', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, FORENSICS_ROLES)) {
      return res.status(403).json({ error: 'Evidence investigation records are restricted to authorized examiners, CISO, and Auditor.' });
    }
    const rawCases = db
      .prepare(
        `SELECT c.id, c.case_code as caseCode, c.incident_id as incidentId, c.title, c.scope, c.status,
                c.legal_hold as legalHold, u.full_name as leadExaminerName, c.opened_at as openedAt, c.is_sample as isSample,
                i.owner_id as incidentOwnerId, i.reporter_id as incidentReporterId
         FROM forensics_cases c
         JOIN users u ON u.id = c.lead_examiner_id
         LEFT JOIN incidents i ON i.id = c.incident_id
         ORDER BY c.opened_at DESC`
      )
      .all() as Array<Record<string, unknown>>;

    const visibleCases = rawCases.filter((c) => {
      const incident = c.incidentId
        ? {
            id: String(c.incidentId),
            ownerId: c.incidentOwnerId ? String(c.incidentOwnerId) : null,
            reporterId: String(c.incidentReporterId ?? ''),
          }
        : null;
      return canViewForensicsRecords(db, { userId: ctx.userId, roles: ctx.roles }, incident);
    });

    const visibleCaseIds = new Set(visibleCases.map((c) => String(c.id)));
    const cases = visibleCases.map(({ incidentOwnerId: _o, incidentReporterId: _r, ...rest }) => rest);

    if (visibleCaseIds.size === 0) {
      return res.json({ cases: [], acquisitions: [], timeline: [], indicators: [] });
    }

    const placeholders = Array.from(visibleCaseIds).map(() => '?').join(',');
    const idParams = Array.from(visibleCaseIds);

    const acquisitions = db
      .prepare(
        `SELECT id, case_id as caseId, source_description as sourceDescription, method, tool_name as toolName,
                tool_version as toolVersion, hash_before as hashBefore, hash_after as hashAfter,
                write_blocker_used as writeBlockerUsed, integrity_status as integrityStatus, acquired_at as acquiredAt
         FROM forensics_acquisitions WHERE case_id IN (${placeholders}) ORDER BY acquired_at DESC`
      )
      .all(...idParams);
    const timeline = db
      .prepare(
        `SELECT id, case_id as caseId, event_time_utc as eventTimeUtc, source_timezone as sourceTimezone,
                clock_offset_seconds as clockOffsetSeconds, source_type as sourceType, host, actor, summary,
                attack_technique as attackTechnique
         FROM forensics_timeline_events WHERE case_id IN (${placeholders}) ORDER BY sort_key ASC LIMIT 100`
      )
      .all(...idParams);
    const indicators = db
      .prepare(
        `SELECT id, case_id as caseId, indicator_type as indicatorType, defanged_value as defangedValue, reputation_note as reputationNote
         FROM forensics_indicators WHERE case_id IN (${placeholders}) ORDER BY created_at DESC LIMIT 100`
      )
      .all(...idParams);
    return res.json({ cases, acquisitions, timeline, indicators });
  });

  router.post('/forensics/:id/legal-hold', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Only the CISO may place or release a legal hold.' });
    }
    if (!requireStepUp(ctx, res)) return;
    const hold = Boolean(req.body?.legalHold);
    const reason = String(req.body?.reason ?? '').trim();
    if (reason.length < 10) return res.status(400).json({ error: 'Provide a reason (10+ characters).' });
    db.prepare('UPDATE forensics_cases SET legal_hold = ? WHERE id = ?').run(hold ? 1 : 0, req.params.id);
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: hold ? 'forensics_legal_hold_placed' : 'forensics_legal_hold_released',
      targetType: 'forensics_case',
      targetId: req.params.id,
      outcome: 'success',
      reason,
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true, legalHold: hold });
  });

  router.post('/forensics/:id/extract-indicators', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, ['security_analyst', 'security_manager', 'incident_response'])) {
      return res.status(403).json({ error: 'Forbidden.' });
    }
    const fCase = db
      .prepare(
        `SELECT c.id, c.incident_id as incidentId, i.owner_id as ownerId, i.reporter_id as reporterId
         FROM forensics_cases c LEFT JOIN incidents i ON i.id = c.incident_id
         WHERE c.id = ? LIMIT 1`
      )
      .get(req.params.id) as { id: string; incidentId: string | null; ownerId: string | null; reporterId: string | null } | undefined;
    if (!fCase) return res.status(404).json({ error: 'Investigation record not found.' });
    const incident = fCase.incidentId
      ? { id: fCase.incidentId, ownerId: fCase.ownerId, reporterId: fCase.reporterId ?? '' }
      : null;
    if (!canViewForensicsRecords(db, { userId: ctx.userId, roles: ctx.roles }, incident)) {
      return res.status(403).json({ error: 'You do not have access to this evidence. Ask the Case Lead.' });
    }
    const text = String(req.body?.text ?? '').slice(0, 10_000);
    const extracted = ForensicsEngine.extractIndicators(text);
    const nowIso = new Date().toISOString();
    for (const ind of extracted) {
      db.prepare(
        `INSERT INTO forensics_indicators (id, case_id, indicator_type, defanged_value, first_seen, reputation_note, created_at)
         VALUES (?, ?, ?, ?, ?, 'Extracted & defanged safely', ?)`
      ).run(crypto.randomUUID(), req.params.id, ind.type, ind.defanged, nowIso, nowIso);
    }
    return res.json({ extracted });
  });

  // ── PROMPT 24: Penetration-Test Engagements ──
  router.get('/pentest', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, PENTEST_ROLES)) {
      return res.status(403).json({ error: 'Access denied.' });
    }
    const engagements = db
      .prepare(
        `SELECT e.id, e.name, e.engagement_type as engagementType, e.purpose, e.status,
                e.window_start as windowStart, e.window_end as windowEnd,
                e.allowed_techniques as allowedTechniques, e.forbidden_techniques as forbiddenTechniques,
                e.emergency_stop_contact as emergencyStopContact, e.emergency_stopped_at as emergencyStoppedAt,
                e.emergency_stop_reason as emergencyStopReason, e.is_sample as isSample,
                a.full_name as approvedByName
         FROM pentest_engagements e
         LEFT JOIN users a ON a.id = e.approved_by
         ORDER BY e.created_at DESC`
      )
      .all();
    const canViewRepro = hasAny(ctx.roles, ['security_manager', 'security_analyst']);
    const findingsRaw = db
      .prepare(
        `SELECT f.id, f.engagement_id as engagementId, a.name as assetName, f.title, f.cwe_ref as cweRef,
                f.cvss_vector as cvssVector, f.cvss_score as cvssScore, f.severity, f.description,
                f.recommendation, f.status, f.retest_passed as retestPassed, f.repro_encrypted_json as reproJson,
                f.is_sample as isSample
         FROM pentest_findings f JOIN secops_assets a ON a.id = f.asset_id
         ORDER BY f.cvss_score DESC`
      )
      .all() as Array<Record<string, unknown>>;

    const findings = findingsRaw.map((f) => {
      let reproPreview: string | null = null;
      if (canViewRepro && typeof f.reproJson === 'string') {
        try {
          reproPreview = decryptField(JSON.parse(f.reproJson), {
            table: 'pentest_findings',
            rowId: String(f.id),
            column: 'repro_encrypted_json',
          });
        } catch {
          reproPreview = '[Encrypted with rotated/unavailable key]';
        }
      }
      const { reproJson: _hidden, ...rest } = f;
      return { ...rest, reproductionDetails: canViewRepro ? reproPreview : '[Restricted — encrypted]' };
    });
    return res.json({ engagements, findings });
  });

  router.post('/pentest/:id/emergency-stop', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, ['security_manager', 'security_analyst', 'it_admin'])) {
      return res.status(403).json({ error: 'Forbidden.' });
    }
    if (!requireStepUp(ctx, res)) return;
    const reason = String(req.body?.reason ?? '').trim();
    if (reason.length < 10) return res.status(400).json({ error: 'Provide an emergency-stop reason (10+ chars).' });
    const nowIso = new Date().toISOString();
    db.prepare(
      `UPDATE pentest_engagements SET status = 'reporting', emergency_stopped_by = ?, emergency_stop_reason = ?, emergency_stopped_at = ?, updated_at = ?
       WHERE id = ? AND status IN ('approved','in_progress')`
    ).run(ctx.userId, reason, nowIso, nowIso, req.params.id);
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'pentest_emergency_stop',
      targetType: 'pentest_engagement',
      targetId: req.params.id,
      outcome: 'success',
      reason,
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true });
  });

  router.post('/pentest/findings/:id/retest', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, ['security_analyst', 'security_manager'])) {
      return res.status(403).json({ error: 'Forbidden.' });
    }
    const result = req.body?.result === 'passed' ? 'passed' : 'failed';
    const notes = String(req.body?.notes ?? '').trim();
    if (notes.length < 10) return res.status(400).json({ error: 'Provide retest verification notes (10+ chars).' });
    const nowIso = new Date().toISOString();
    db.prepare(
      'INSERT INTO pentest_retests (id, finding_id, tester_id, result, notes, tested_at) VALUES (?, ?, ?, ?, ?, ?)'
    ).run(crypto.randomUUID(), req.params.id, ctx.userId, result, notes, nowIso);
    db.prepare(
      'UPDATE pentest_findings SET retest_passed = ?, status = ?, updated_at = ? WHERE id = ?'
    ).run(result === 'passed' ? 1 : 0, result === 'passed' ? 'closed' : 'in_remediation', nowIso, req.params.id);
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'pentest_retest_recorded',
      targetType: 'pentest_finding',
      targetId: req.params.id,
      outcome: 'success',
      reason: `${result} — ${notes}`,
      ipHash: getClientIpHash(req),
    });
    return res.json({ ok: true, result });
  });

  // ── PROMPT 25: Metrics, Risk Register & Snapshots ──
  router.get('/metrics-risk', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, SECOPS_READ_ROLES)) return res.status(403).json({ error: 'Access denied.' });
    const snapshot = metrics.computeSnapshot();
    const risks = db
      .prepare(
        `SELECT r.id, r.statement, r.affected_assets as affectedAssets, r.threat, r.vulnerability,
                r.likelihood, r.impact, r.inherent_score as inherentScore, r.residual_score as residualScore,
                r.treatment, r.status, r.review_date as reviewDate, r.nist_function as nistFunction,
                u.full_name as ownerName, r.is_sample as isSample
         FROM risk_register r LEFT JOIN users u ON u.id = r.owner_id
         ORDER BY r.residual_score DESC`
      )
      .all();
    const savedSnapshots = db
      .prepare('SELECT id, period_label as periodLabel, sample_size as sampleSize, created_at as createdAt FROM metric_snapshots ORDER BY created_at DESC LIMIT 10')
      .all();
    return res.json({ snapshot, risks, savedSnapshots });
  });

  router.post('/metrics-risk/snapshot', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, ['security_manager', 'executive', 'auditor'])) {
      return res.status(403).json({ error: 'Only CISO, Executive, or Auditor can lock a metric snapshot.' });
    }
    const label = String(req.body?.periodLabel ?? new Date().toISOString().slice(0, 7)).slice(0, 40);
    const snap = metrics.computeSnapshot();
    const id = crypto.randomUUID();
    db.prepare(
      `INSERT INTO metric_snapshots (id, period_label, payload_json, sample_size, is_sample, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(id, label, JSON.stringify(snap), snap.sampleSizes.incidents, snap.isSampleData ? 1 : 0, ctx.userId, new Date().toISOString());
    return res.status(201).json({ id, periodLabel: label });
  });

  router.post('/metrics-risk/risks', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, ['security_manager', 'security_analyst'])) {
      return res.status(403).json({ error: 'Forbidden.' });
    }
    const likelihood = Math.min(5, Math.max(1, Number(req.body?.likelihood ?? 3)));
    const impact = Math.min(5, Math.max(1, Number(req.body?.impact ?? 3)));
    const statement = String(req.body?.statement ?? '').trim();
    if (statement.length < 10) return res.status(400).json({ error: 'Risk statement must be at least 10 characters.' });
    const treatment = ['accept', 'reduce', 'transfer', 'avoid'].includes(String(req.body?.treatment))
      ? String(req.body?.treatment)
      : 'reduce';
    const score = likelihood * impact;
    if (treatment === 'accept' && score >= 12 && !ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Only the CISO may accept high or critical risks.' });
    }
    const nowIso = new Date().toISOString();
    const id = crypto.randomUUID();
    db.prepare(
      `INSERT INTO risk_register (id, statement, affected_assets, threat, vulnerability, likelihood, impact, inherent_score, residual_score, treatment, status, owner_id, review_date, nist_function, is_sample, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, 0, ?, ?)`
    ).run(
      id,
      statement.slice(0, 400),
      String(req.body?.affectedAssets ?? 'Internal systems').slice(0, 200),
      String(req.body?.threat ?? 'Operational risk').slice(0, 200),
      String(req.body?.vulnerability ?? 'Pending assessment').slice(0, 200),
      likelihood,
      impact,
      score,
      score,
      treatment,
      ctx.userId,
      new Date(Date.now() + 30 * 86_400_000).toISOString(),
      ['Govern', 'Identify', 'Protect', 'Detect', 'Respond', 'Recover'].includes(String(req.body?.nistFunction))
        ? String(req.body?.nistFunction)
        : 'Identify',
      nowIso,
      nowIso
    );
    return res.status(201).json({ id, score });
  });

  // ── PROMPT 26: Audit Anchors, Encryption Metadata & Break-Glass ──
  router.get('/assurance', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, ['auditor', 'security_manager'])) {
      return res.status(403).json({ error: 'Assurance ledger & anchoring are restricted to Auditor and CISO.' });
    }
    const anchors = db
      .prepare(
        `SELECT a.id, a.range_from_id as rangeFromId, a.range_to_id as rangeToId, a.entry_count as entryCount,
                a.merkle_root as merkleRoot, a.external_ref as externalRef, a.anchored_at as anchoredAt
         FROM audit_anchors a ORDER BY a.anchored_at DESC LIMIT 20`
      )
      .all();
    const keys = db
      .prepare('SELECT key_id as keyId, purpose, version, status, rotated_at as rotatedAt, created_at as createdAt FROM crypto_key_metadata ORDER BY version DESC')
      .all();
    const breakGlass = db
      .prepare('SELECT id, target_table as targetTable, target_column as targetColumn, reason, status, expires_at as expiresAt, created_at as createdAt FROM break_glass_events ORDER BY created_at DESC LIMIT 10')
      .all();
    return res.json({
      chainStatus: verifyAuditHashChain(),
      anchorVerification: anchoring.verifyAnchors(),
      anchors,
      keys,
      loadedKeyIds: getRegisteredKeyIds(),
      breakGlass,
    });
  });

  router.post('/assurance/anchor', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, ['auditor', 'security_manager'])) {
      return res.status(403).json({ error: 'Only Auditor or CISO may create an audit Merkle anchor.' });
    }
    if (!requireStepUp(ctx, res)) return;
    const anchor = anchoring.createAnchor(ctx.userId);
    appendAuditLog({
      actorId: ctx.userId,
      actorType: 'user',
      action: 'audit_merkle_anchor_created',
      targetType: 'audit_anchor',
      targetId: anchor.id,
      outcome: 'success',
      reason: `Range ${anchor.rangeFromId}-${anchor.rangeToId} (${anchor.entryCount} entries)`,
      ipHash: getClientIpHash(req),
    });
    return res.status(201).json({ anchor, verification: anchoring.verifyAnchors() });
  });

  // ── PROMPT 27: Resilience & Isolated Exercise Mode ──
  router.get('/resilience', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!hasAny(ctx.roles, SECOPS_READ_ROLES) && !ctx.roles.includes('system_admin')) {
      return res.status(403).json({ error: 'Access denied.' });
    }
    const runs = db
      .prepare(
        `SELECT r.id, r.title, r.scenario_type as scenarioType, r.status, r.started_at as startedAt,
                r.ended_at as endedAt, r.lessons_learned as lessonsLearned, u.full_name as startedByName
         FROM exercise_runs r JOIN users u ON u.id = r.started_by
         ORDER BY r.started_at DESC LIMIT 15`
      )
      .all();
    const killEvents = db
      .prepare(
        `SELECT k.id, k.scope, k.action, k.reason, u.full_name as actorName, k.created_at as createdAt
         FROM secops_kill_switch_events k JOIN users u ON u.id = k.actor_id
         ORDER BY k.created_at DESC LIMIT 10`
      )
      .all();
    return res.json({
      killSwitchAll: Boolean(getPolicyValue<boolean>('secops_kill_switch_all', false)),
      labModeOnly: Boolean(getPolicyValue<boolean>('secops_lab_mode_only', true)),
      maintenanceReadOnly: Boolean(getPolicyValue<boolean>('maintenance_read_only', false)),
      runs,
      killEvents,
    });
  });

  router.post('/resilience/exercises', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Only the CISO may start a tabletop exercise run.' });
    }
    const title = String(req.body?.title ?? '').trim();
    const scenarioType = String(req.body?.scenarioType ?? 'phishing_campaign');
    if (title.length < 5) return res.status(400).json({ error: 'Title must be at least 5 characters.' });
    if (!['phishing_campaign', 'ransomware_tabletop', 'siem_outage', 'credential_leak', 'ddos_spike'].includes(scenarioType)) {
      return res.status(400).json({ error: 'Invalid scenario type.' });
    }
    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    db.prepare(
      `INSERT INTO exercise_runs (id, title, scenario_type, status, started_by, started_at, is_exercise)
       VALUES (?, ?, ?, 'active', ?, ?, 1)`
    ).run(id, title.slice(0, 140), scenarioType, ctx.userId, nowIso);
    db.prepare(
      `INSERT INTO exercise_events (id, run_id, actor_id, action, note, created_at, is_exercise)
       VALUES (?, ?, ?, 'started', 'Isolated exercise started — no real notifications sent and live dashboards unaffected.', ?, 1)`
    ).run(crypto.randomUUID(), id, ctx.userId, nowIso);
    return res.status(201).json({ id, status: 'active' });
  });

  router.post('/resilience/exercises/:id/complete', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    if (!ctx.roles.includes('security_manager')) {
      return res.status(403).json({ error: 'Only the CISO may close a tabletop exercise.' });
    }
    const lessons = String(req.body?.lessonsLearned ?? '').trim().slice(0, 1000);
    const nowIso = new Date().toISOString();
    db.prepare(
      "UPDATE exercise_runs SET status = 'completed', ended_at = ?, lessons_learned = ? WHERE id = ?"
    ).run(nowIso, lessons || 'Completed tabletop exercise.', req.params.id);
    return res.json({ ok: true });
  });

  // Safe CVSS vector scorer helper for UI preview
  router.post('/pentest/score-cvss', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    return res.json(PentestEngine.scoreFromCvssVector(String(req.body?.vector ?? '')));
  });

  // Global search endpoint for Command Palette (Unit 6, 7 & 8: strictly scoped, never leaks hidden incidents or evidence filenames)
  router.get('/search', (req, res) => {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const q = String(req.query.q ?? '').trim().toLowerCase();
    if (q.length < 2) return res.json({ incidents: [], assets: [], alerts: [] });
    const like = `%${q}%`;
    const isPureSysAdmin = ctx.roles.every((r) => r === 'system_admin');
    const isExecutiveOnly = ctx.roles.every((r) => r === 'executive');

    let incidents: Array<Record<string, unknown>> = [];
    if (!isPureSysAdmin && !isExecutiveOnly) {
      const userRow = db
        .prepare('SELECT is_verified_external FROM users WHERE id = ? LIMIT 1')
        .get(ctx.userId) as { is_verified_external: number } | undefined;
      const viewer = {
        userId: ctx.userId,
        roles: ctx.roles,
        isVerifiedExternal: Number(userRow?.is_verified_external ?? 0) === 1,
      };
      const candidates = db
        .prepare(
          `SELECT id, display_id as displayId, title, severity, status, reporter_id, owner_id, wing_team_id
           FROM incidents
           WHERE (lower(display_id) LIKE ? OR lower(title) LIKE ? OR lower(affected_asset) LIKE ?)
           ORDER BY created_at DESC LIMIT 40`
        )
        .all(like, like, like) as Array<Record<string, unknown>>;
      incidents = candidates
        .filter((row) => canUserAccessIncidentStrict(db, viewer, row))
        .slice(0, 6)
        .map(({ reporter_id: _rep, owner_id: _own, wing_team_id: _w, ...safe }) => safe);
    }
    const assets = hasAny(ctx.roles, SECOPS_READ_ROLES)
      ? db
          .prepare('SELECT id, name, hostname, environment FROM secops_assets WHERE lower(name) LIKE ? OR lower(hostname) LIKE ? LIMIT 5')
          .all(like, like)
      : [];
    const alerts = hasAny(ctx.roles, ['security_analyst', 'security_manager', 'incident_response', 'auditor'])
      ? db
          .prepare('SELECT id, title, severity, status FROM soc_alerts WHERE lower(title) LIKE ? OR lower(host) LIKE ? LIMIT 5')
          .all(like, like)
      : [];
    return res.json({ incidents, assets, alerts });
  });

  return router;
}
