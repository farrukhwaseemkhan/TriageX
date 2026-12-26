import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  IncidentCategory,
  IncidentStatus,
  RoleName,
  SeverityLevel,
  SourceType,
} from '../src/shared/types.ts';
import {
  DATA_DIR,
  EVIDENCE_DIR,
  hashPassword,
  sha256Hex,
} from './security.ts';
import { enableStrictGrantEnforcement, initAccessGovernanceSchema } from './accessgovernance/schema.ts';
import { initSecurityOperationsSchema } from './securityoperations/schema.ts';
import { seedSecurityOperationsIfEmpty } from './securityoperations/seed.ts';
import { SecurityHardeningMigration } from './hardening.ts';
import { PromptPackMigration } from './promptpack_migration.ts';

const DB_PATH = path.join(DATA_DIR, 'cims.db');

export const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA foreign_keys = ON;');
db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA synchronous = FULL;');

/** Flushes SQLite WAL frames into the main database file so sudden restarts or rebuilds keep recent writes. */
export function flushDatabaseWal(): void {
  try {
    db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
  } catch {
    // Non-fatal if another reader holds a snapshot lock during checkpoint
  }
}

let dbClosed = false;
export function closeDatabase(): void {
  if (dbClosed) return;
  dbClosed = true;
  flushDatabaseWal();
  try {
    db.close();
  } catch {
    // Ignore double-close during shutdown
  }
}

export function initSchema(): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT,
      full_name TEXT NOT NULL,
      display_name TEXT NOT NULL,
      department TEXT NOT NULL DEFAULT 'General',
      job_title TEXT NOT NULL DEFAULT 'Staff',
      avatar_url TEXT,
      theme_pref TEXT NOT NULL DEFAULT 'system' CHECK (theme_pref IN ('light','dark','system')),
      notification_pref TEXT NOT NULL DEFAULT '{"email":true,"inApp":true}',
      privacy_prefs TEXT NOT NULL DEFAULT '{"profileVisibility":"everyone","hideEmailFromDirectory":true,"hideOnlineStatus":true,"readReceipts":true,"chatRetentionDays":30,"appLockMinutes":15}',
      is_active INTEGER NOT NULL DEFAULT 1,
      email_verified INTEGER NOT NULL DEFAULT 1,
      is_verified_external INTEGER NOT NULL DEFAULT 0,
      mfa_enabled INTEGER NOT NULL DEFAULT 0,
      totp_secret TEXT,
      failed_login_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      requested_role TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS user_roles (
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      role TEXT NOT NULL CHECK (role IN ('system_admin','security_analyst','incident_response','employee','security_manager','it_admin','executive','auditor','external_reporter')),
      assigned_by TEXT,
      assigned_at TEXT NOT NULL,
      PRIMARY KEY (user_id, role)
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL UNIQUE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      ip_hash TEXT NOT NULL,
      user_agent TEXT NOT NULL,
      device_label TEXT NOT NULL,
      mfa_verified INTEGER NOT NULL DEFAULT 0,
      step_up_until TEXT,
      last_active_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      revoked_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS otp_challenges (
      id TEXT PRIMARY KEY,
      user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
      email TEXT NOT NULL COLLATE NOCASE,
      purpose TEXT NOT NULL CHECK (purpose IN ('login_otp','verify_email','password_reset')),
      code_hash TEXT NOT NULL,
      salt TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      expires_at TEXT NOT NULL,
      consumed_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS recovery_codes (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      code_hash TEXT NOT NULL,
      used_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS login_history (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      method TEXT NOT NULL,
      ip_hash TEXT NOT NULL,
      device_label TEXT NOT NULL,
      outcome TEXT NOT NULL CHECK (outcome IN ('success','failed')),
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS incidents (
      id TEXT PRIMARY KEY,
      display_id TEXT NOT NULL UNIQUE,
      title TEXT NOT NULL CHECK (length(title) BETWEEN 5 AND 120),
      description TEXT NOT NULL CHECK (length(description) BETWEEN 20 AND 5000),
      category TEXT NOT NULL CHECK (category IN ('phishing','malware','unauthorized_access','data_breach','denial_of_service','policy_violation','other')),
      severity TEXT CHECK (severity IS NULL OR severity IN ('critical','high','medium','low')),
      suggested_severity TEXT CHECK (suggested_severity IS NULL OR suggested_severity IN ('critical','high','medium','low')),
      status TEXT NOT NULL CHECK (status IN ('reported','triage','assigned','investigating','contained','resolved','closed','rejected')),
      affected_asset TEXT NOT NULL,
      discovery_time TEXT NOT NULL,
      contact_info TEXT,
      source_type TEXT NOT NULL CHECK (source_type IN ('user','siem','firewall','email_gateway')),
      external_ref TEXT,
      source_timestamp TEXT,
      reporter_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      is_confidential INTEGER NOT NULL DEFAULT 0,
      owner_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
      owner_team TEXT,
      triage_due_at TEXT NOT NULL,
      triaged_at TEXT,
      closed_at TEXT,
      involves_regulated_data INTEGER NOT NULL DEFAULT 0,
      legal_impact INTEGER NOT NULL DEFAULT 0,
      duplicate_of TEXT REFERENCES incidents(id) ON DELETE RESTRICT,
      rejection_reason TEXT,
      idempotency_key TEXT UNIQUE,
      row_version INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      CHECK (status NOT IN ('assigned','investigating','contained','resolved','closed') OR owner_id IS NOT NULL)
    );

    CREATE TABLE IF NOT EXISTS incident_status_history (
      id TEXT PRIMARY KEY,
      incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
      from_status TEXT,
      to_status TEXT NOT NULL,
      actor_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      reason TEXT NOT NULL CHECK (length(trim(reason)) >= 3),
      at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS incident_assignments (
      id TEXT PRIMARY KEY,
      incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
      assignee_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
      assignee_team TEXT,
      assigned_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      reason TEXT NOT NULL CHECK (length(trim(reason)) >= 3),
      at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS incident_notes (
      id TEXT PRIMARY KEY,
      incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
      author_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      kind TEXT NOT NULL CHECK (kind IN ('containment','remediation','recovery','investigation')),
      body TEXT NOT NULL,
      corrects_id TEXT REFERENCES incident_notes(id) ON DELETE RESTRICT,
      at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS response_actions (
      id TEXT PRIMARY KEY,
      incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
      type TEXT NOT NULL CHECK (type IN ('containment','remediation','recovery','investigation')),
      description TEXT NOT NULL,
      affects_live_system INTEGER NOT NULL DEFAULT 0,
      requested_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      approval_status TEXT NOT NULL CHECK (approval_status IN ('pending','approved','denied','simulated_executed','failed')),
      approved_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      approved_at TEXT,
      outcome TEXT,
      simulated INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS recovery_results (
      id TEXT PRIMARY KEY,
      incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
      source TEXT NOT NULL CHECK (source IN ('manual','backup_system')),
      status TEXT NOT NULL CHECK (status IN ('verified_success','failed')),
      system_name TEXT NOT NULL,
      entered_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      notes TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS evidence (
      id TEXT PRIMARY KEY,
      incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
      storage_name TEXT NOT NULL UNIQUE,
      original_name TEXT NOT NULL,
      mime TEXT NOT NULL,
      size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
      sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
      uploader_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      uploaded_at TEXT NOT NULL,
      restricted INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS evidence_access_log (
      id TEXT PRIMARY KEY,
      evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE RESTRICT,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      action TEXT NOT NULL,
      at TEXT NOT NULL,
      hash_verified INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS closures (
      id TEXT PRIMARY KEY,
      incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
      summary TEXT NOT NULL CHECK (length(trim(summary)) >= 10),
      root_cause TEXT NOT NULL CHECK (length(trim(root_cause)) >= 5),
      verification_result TEXT NOT NULL CHECK (length(trim(verification_result)) >= 5),
      closed_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      closed_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS reopens (
      id TEXT PRIMARY KEY,
      incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
      reason TEXT NOT NULL CHECK (length(trim(reason)) >= 5),
      reopened_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      reopened_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS post_incident_reviews (
      id TEXT PRIMARY KEY,
      incident_id TEXT NOT NULL UNIQUE REFERENCES incidents(id) ON DELETE RESTRICT,
      due_at TEXT NOT NULL,
      completed_at TEXT,
      body TEXT,
      author_id TEXT REFERENCES users(id) ON DELETE RESTRICT
    );

    CREATE TABLE IF NOT EXISTS legal_notification_decisions (
      id TEXT PRIMARY KEY,
      incident_id TEXT NOT NULL UNIQUE REFERENCES incidents(id) ON DELETE RESTRICT,
      notification_needed INTEGER NOT NULL,
      decided_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      decided_at TEXT NOT NULL,
      note TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sharing_approvals (
      id TEXT PRIMARY KEY,
      incident_id TEXT REFERENCES incidents(id) ON DELETE RESTRICT,
      approved_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      sharing_level TEXT NOT NULL CHECK (sharing_level IN ('internal_restricted','regulator_only','external_partner')),
      recipient_label TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS notifications (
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

    CREATE TABLE IF NOT EXISTS escalations (
      id TEXT PRIMARY KEY,
      incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
      level TEXT NOT NULL CHECK (level IN ('high','critical')),
      due_at TEXT NOT NULL,
      acknowledged_at TEXT,
      acknowledged_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      escalated_at TEXT
    );

    CREATE TABLE IF NOT EXISTS audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      at TEXT NOT NULL,
      actor_id TEXT,
      actor_type TEXT NOT NULL CHECK (actor_type IN ('user','system','external')),
      action TEXT NOT NULL,
      target_type TEXT NOT NULL,
      target_id TEXT NOT NULL,
      outcome TEXT NOT NULL CHECK (outcome IN ('success','denied','failed')),
      reason TEXT,
      ip_hash TEXT,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS policy_settings (
      key TEXT PRIMARY KEY,
      value_json TEXT NOT NULL,
      updated_by TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS connectors (
      name TEXT PRIMARY KEY,
      label TEXT NOT NULL,
      direction TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      secret_hash TEXT NOT NULL,
      last_seen_at TEXT,
      status TEXT NOT NULL CHECK (status IN ('ok','unavailable')),
      simulated INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS threat_lookups (
      id TEXT PRIMARY KEY,
      incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
      indicator TEXT NOT NULL,
      indicator_type TEXT NOT NULL CHECK (indicator_type IN ('ip','domain','url','sha256')),
      reputation TEXT NOT NULL CHECK (reputation IN ('malicious','suspicious','clean','unknown')),
      category TEXT NOT NULL,
      source TEXT NOT NULL,
      retrieved_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS support_messages (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      visitor_key TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('user','assistant','system')),
      body TEXT NOT NULL,
      tool_action TEXT,
      helpful INTEGER,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS handoff_tickets (
      id TEXT PRIMARY KEY,
      user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
      user_email TEXT,
      summary TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('open','in_progress','resolved')),
      admin_reply TEXT,
      created_at TEXT NOT NULL,
      resolved_at TEXT
    );

    CREATE TABLE IF NOT EXISTS simulated_emails (
      id TEXT PRIMARY KEY,
      to_email TEXT NOT NULL,
      subject TEXT NOT NULL,
      body_preview TEXT NOT NULL,
      otp_demo_hint TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS backup_drills (
      id TEXT PRIMARY KEY,
      initiated_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      status TEXT NOT NULL CHECK (status IN ('verified_ok','failed')),
      duration_ms INTEGER NOT NULL,
      record_count INTEGER NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS threat_feed_events (
      id TEXT PRIMARY KEY,
      incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
      indicator TEXT NOT NULL,
      indicator_type TEXT NOT NULL CHECK (indicator_type IN ('ip','domain','url','sha256')),
      reputation TEXT NOT NULL CHECK (reputation IN ('malicious','suspicious','clean','unknown')),
      confidence INTEGER NOT NULL DEFAULT 85 CHECK (confidence >= 0 AND confidence <= 100),
      severity TEXT NOT NULL DEFAULT 'medium' CHECK (severity IN ('critical','high','medium','low')),
      category TEXT NOT NULL,
      source TEXT NOT NULL,
      observed_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS threat_vectors (
      id TEXT PRIMARY KEY,
      incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
      origin_city TEXT NOT NULL,
      origin_country TEXT NOT NULL,
      origin_code TEXT NOT NULL,
      origin_lat REAL NOT NULL,
      origin_lon REAL NOT NULL,
      target_site TEXT NOT NULL,
      target_lat REAL NOT NULL,
      target_lon REAL NOT NULL,
      attack_vector TEXT NOT NULL,
      category TEXT NOT NULL CHECK (category IN ('phishing','malware','unauthorized_access','data_breach','denial_of_service','policy_violation','other')),
      severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low')),
      protocol TEXT NOT NULL,
      event_count INTEGER NOT NULL DEFAULT 1,
      blocked_rate INTEGER NOT NULL DEFAULT 90 CHECK (blocked_rate >= 0 AND blocked_rate <= 100),
      source_ip TEXT NOT NULL,
      observed_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ai_inference_logs (
      id TEXT PRIMARY KEY,
      feature TEXT NOT NULL CHECK (feature IN ('triage_suggest','incident_summary','support_chat')),
      provider TEXT NOT NULL CHECK (provider IN ('gemini','third_party')),
      model TEXT NOT NULL,
      outcome TEXT NOT NULL CHECK (outcome IN ('success','failed')),
      latency_ms INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    -- Indexes for fast queries (NFR-10, NFR-19)
    CREATE INDEX IF NOT EXISTS idx_incidents_status_sev_created ON incidents(status, severity, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_incidents_owner ON incidents(owner_id);
    CREATE INDEX IF NOT EXISTS idx_incidents_reporter ON incidents(reporter_id);
    CREATE INDEX IF NOT EXISTS idx_incidents_dup ON incidents(affected_asset, category, discovery_time);
    CREATE INDEX IF NOT EXISTS idx_notif_recipient ON notifications(recipient_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at DESC);
    CREATE INDEX IF NOT EXISTS idx_threat_feed_observed ON threat_feed_events(observed_at DESC);
    CREATE INDEX IF NOT EXISTS idx_threat_vectors_observed ON threat_vectors(observed_at DESC);
    CREATE INDEX IF NOT EXISTS idx_ai_inference_created ON ai_inference_logs(created_at DESC);
  `);

  // Append-only triggers
  const appendOnlyTables = [
    'incident_status_history',
    'incident_assignments',
    'incident_notes',
    'evidence_access_log',
    'closures',
    'reopens',
    'audit_log',
  ];
  for (const tbl of appendOnlyTables) {
    db.exec(`
      CREATE TRIGGER IF NOT EXISTS trg_${tbl}_no_update
      BEFORE UPDATE ON ${tbl}
      BEGIN
        SELECT RAISE(ABORT, '${tbl} is append-only');
      END;
      CREATE TRIGGER IF NOT EXISTS trg_${tbl}_no_delete
      BEFORE DELETE ON ${tbl}
      BEGIN
        SELECT RAISE(ABORT, '${tbl} is append-only');
      END;
    `);
  }

  // Idempotent migration for requested_role on pre-existing databases
  try {
    db.exec('ALTER TABLE users ADD COLUMN requested_role TEXT;');
  } catch {
    // Column already exists
  }
}

export function appendAuditLog(params: {
  actorId: string | null;
  actorType: 'user' | 'system' | 'external';
  action: string;
  targetType: string;
  targetId: string;
  outcome: 'success' | 'denied' | 'failed';
  reason?: string | null;
  ipHash?: string | null;
  at?: string;
}): void {
  const at = params.at ?? new Date().toISOString();
  const lastRow = db.prepare('SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1').get() as
    | { entry_hash: string }
    | undefined;
  const prevHash = lastRow?.entry_hash ?? 'GENESIS_0000000000000000000000000000000000000000000000000000000000000000';
  const payload = JSON.stringify({
    at,
    actorId: params.actorId,
    actorType: params.actorType,
    action: params.action,
    targetType: params.targetType,
    targetId: params.targetId,
    outcome: params.outcome,
    reason: params.reason ?? null,
  });
  const entryHash = sha256Hex(`${prevHash}|${payload}`);
  db.prepare(
    `INSERT INTO audit_log (at, actor_id, actor_type, action, target_type, target_id, outcome, reason, ip_hash, prev_hash, entry_hash)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    at,
    params.actorId,
    params.actorType,
    params.action,
    params.targetType,
    params.targetId,
    params.outcome,
    params.reason ?? null,
    params.ipHash ?? null,
    prevHash,
    entryHash
  );
}

export function verifyAuditHashChain(): { valid: boolean; totalEntries: number; brokenAtId: number | null } {
  const rows = db
    .prepare(
      'SELECT id, at, actor_id, actor_type, action, target_type, target_id, outcome, reason, prev_hash, entry_hash FROM audit_log ORDER BY id ASC'
    )
    .all() as Array<{
    id: number;
    at: string;
    actor_id: string | null;
    actor_type: string;
    action: string;
    target_type: string;
    target_id: string;
    outcome: string;
    reason: string | null;
    prev_hash: string;
    entry_hash: string;
  }>;

  let expectedPrev = 'GENESIS_0000000000000000000000000000000000000000000000000000000000000000';
  for (const row of rows) {
    if (row.prev_hash !== expectedPrev) {
      return { valid: false, totalEntries: rows.length, brokenAtId: row.id };
    }
    const payload = JSON.stringify({
      at: row.at,
      actorId: row.actor_id,
      actorType: row.actor_type,
      action: row.action,
      targetType: row.target_type,
      targetId: row.target_id,
      outcome: row.outcome,
      reason: row.reason ?? null,
    });
    const recomputed = sha256Hex(`${row.prev_hash}|${payload}`);
    if (recomputed !== row.entry_hash) {
      return { valid: false, totalEntries: rows.length, brokenAtId: row.id };
    }
    expectedPrev = row.entry_hash;
  }
  return { valid: true, totalEntries: rows.length, brokenAtId: null };
}

export function getPolicyValue<T>(key: string, fallback: T): T {
  const row = db.prepare('SELECT value_json FROM policy_settings WHERE key = ?').get(key) as
    | { value_json: string }
    | undefined;
  if (!row) return fallback;
  try {
    return JSON.parse(row.value_json) as T;
  } catch {
    return fallback;
  }
}

export function nextIncidentDisplayId(): string {
  const year = new Date().getUTCFullYear();
  const row = db.prepare('SELECT COUNT(*) as cnt FROM incidents').get() as { cnt: number };
  const seq = String(row.cnt + 1).padStart(6, '0');
  return `INC-${year}-${seq}`;
}

export function seedDatabaseIfEmpty(): void {
  const userCount = (db.prepare('SELECT COUNT(*) as c FROM users').get() as { c: number }).c;
  if (userCount > 0) return;

  const now = Date.now();
  const hoursAgo = (h: number) => new Date(now - h * 3600_000).toISOString();
  const daysAgo = (d: number) => new Date(now - d * 86400_000).toISOString();
  const hoursFromNow = (h: number) => new Date(now + h * 3600_000).toISOString();

  const isProduction = process.env.NODE_ENV === 'production';
  const configuredAdminPasscode = process.env.CIMS_ADMIN_PASSCODE?.trim();
  const adminPasswordHash = configuredAdminPasscode ? hashPassword(configuredAdminPasscode) : null;
  const rawAdminEmail = process.env.CIMS_ADMIN_EMAIL?.trim().toLowerCase() ?? '';
  const initialAdminEmail =
    rawAdminEmail && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawAdminEmail)
      ? rawAdminEmail
      : 'sysadmin@indusgrid-demo.example';

  if (isProduction) {
    // Production empty-database bootstrap: ONLY the single unclaimed initial System Administrator
    // and required reference policy settings. Zero demo users, simulated connectors, or sample records.
    db.prepare(
      `INSERT INTO users (id, email, password_hash, full_name, display_name, department, job_title, avatar_url, is_active, email_verified, is_verified_external, mfa_enabled, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 1, 1, 0, 0, ?)`
    ).run(
      '11111111-1111-4111-8111-111111111101',
      initialAdminEmail,
      adminPasswordHash,
      'System Administrator',
      'SysAdmin',
      'Platform & IT Infrastructure',
      'System Administrator',
      new Date(now).toISOString()
    );
    db.prepare(
      'INSERT INTO user_roles (user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?)'
    ).run('11111111-1111-4111-8111-111111111101', 'system_admin', '11111111-1111-4111-8111-111111111101', new Date(now).toISOString());

    const prodPolicies: Array<[string, unknown]> = [
      ['triage_target_high_min', 60],
      ['triage_target_other_min', 240],
      ['escalation_critical_min', 15],
      ['escalation_high_min', 60],
      ['retention_days', 365],
      ['evidence_max_mb', 10],
      ['evidence_allowed_types', ['pdf', 'png', 'jpg', 'jpeg', 'txt', 'log', 'csv', 'pcap', 'eml', 'zip']],
      ['review_due_days', 14],
      ['duplicate_window_minutes', 120],
      ['idle_timeout_min', 15],
      ['ai_enabled', true],
      ['assistant_enabled', true],
      ['passkeys_enabled', true],
      ['maintenance_read_only', false],
    ];
    const insertProdPolicy = db.prepare(
      'INSERT INTO policy_settings (key, value_json, updated_by, updated_at) VALUES (?, ?, ?, ?)'
    );
    for (const [k, v] of prodPolicies) {
      insertProdPolicy.run(k, JSON.stringify(v), '11111111-1111-4111-8111-111111111101', new Date(now).toISOString());
    }
    return;
  }

  const demoUsers: Array<{
    id: string;
    email: string;
    fullName: string;
    displayName: string;
    department: string;
    jobTitle: string;
    avatarUrl: string | null;
    roles: RoleName[];
    verifiedExternal?: boolean;
    mfaEnabled?: boolean;
    passwordHash?: string | null;
  }> = [
    {
      id: '11111111-1111-4111-8111-111111111101',
      email: initialAdminEmail,
      fullName: 'System Administrator',
      displayName: 'SysAdmin',
      department: 'Platform & IT Infrastructure',
      jobTitle: 'System Administrator',
      avatarUrl: null,
      roles: ['system_admin'],
      passwordHash: adminPasswordHash,
    },
    {
      id: '11111111-1111-4111-8111-111111111112',
      email: 'itadmin@indusgrid-demo.example',
      fullName: 'IT Administrator',
      displayName: 'IT Admin',
      department: 'Platform & IT Infrastructure',
      jobTitle: 'IT / ID Administrator',
      avatarUrl: null,
      roles: ['it_admin'],
    },
    {
      id: '11111111-1111-4111-8111-111111111102',
      email: 'ayesha.tariq@indusgrid-demo.example',
      fullName: 'Ayesha Tariq',
      displayName: 'Ayesha Tariq',
      department: 'Security Operations Center',
      jobTitle: 'Lead Security Analyst',
      avatarUrl: '/src/assets/images/avatar_analyst_ayesha_1797595512988.jpg',
      roles: ['security_analyst'],
    },
    {
      id: '11111111-1111-4111-8111-111111111103',
      email: 'bilal.ahmed@indusgrid-demo.example',
      fullName: 'Bilal Ahmed',
      displayName: 'Bilal Ahmed',
      department: 'CSIRT / Incident Response',
      jobTitle: 'Senior Incident Responder',
      avatarUrl: null,
      roles: ['incident_response'],
    },
    {
      id: '11111111-1111-4111-8111-111111111104',
      email: 'zoya.malik@indusgrid-demo.example',
      fullName: 'Zoya Malik',
      displayName: 'Zoya Malik',
      department: 'CSIRT / Incident Response',
      jobTitle: 'Cloud & Endpoint Responder',
      avatarUrl: null,
      roles: ['incident_response'],
    },
    {
      id: '11111111-1111-4111-8111-111111111105',
      email: 'tariq.mahmood@indusgrid-demo.example',
      fullName: 'Tariq Mahmood',
      displayName: 'Tariq Mahmood',
      department: 'Information Security Governance',
      jobTitle: 'Security Manager / CISO',
      avatarUrl: null,
      roles: ['security_manager'],
    },
    {
      id: '11111111-1111-4111-8111-111111111106',
      email: 'kamran.qureshi@indusgrid-demo.example',
      fullName: 'Dr. Kamran Qureshi',
      displayName: 'Kamran Qureshi',
      department: 'Executive Leadership',
      jobTitle: 'Chief Risk Officer',
      avatarUrl: null,
      roles: ['executive'],
    },
    {
      id: '11111111-1111-4111-8111-111111111107',
      email: 'nadia.rehman@indusgrid-demo.example',
      fullName: 'Nadia Rehman',
      displayName: 'Nadia Rehman',
      department: 'Internal Audit & Assurance',
      jobTitle: 'Lead Security Auditor',
      avatarUrl: null,
      roles: ['auditor'],
    },
    {
      id: '11111111-1111-4111-8111-111111111108',
      email: 'hamza.siddiqui@indusgrid-demo.example',
      fullName: 'Hamza Siddiqui',
      displayName: 'Hamza Siddiqui',
      department: 'Platform & IT Infrastructure',
      jobTitle: 'Staff Member',
      avatarUrl: null,
      roles: ['employee'],
    },
    {
      id: '11111111-1111-4111-8111-111111111109',
      email: 'sana.noor@indusgrid-demo.example',
      fullName: 'Sana Noor',
      displayName: 'Sana Noor',
      department: 'Platform & IT Infrastructure',
      jobTitle: 'Staff Coordinator',
      avatarUrl: null,
      roles: ['employee'],
    },
    {
      id: '11111111-1111-4111-8111-111111111110',
      email: 'usman.raza@vendor-partner.example',
      fullName: 'Usman Raza',
      displayName: 'Usman Raza',
      department: 'External Partner',
      jobTitle: 'Grid Telemetry Contractor',
      avatarUrl: null,
      roles: ['external_reporter'],
      verifiedExternal: true,
    },
    {
      id: '11111111-1111-4111-8111-111111111111',
      email: 'mehreen.abbas@supplier-demo.example',
      fullName: 'Mehreen Abbas',
      displayName: 'Mehreen Abbas',
      department: 'External Partner',
      jobTitle: 'Third-Party Billing Contact',
      avatarUrl: null,
      roles: ['external_reporter'],
      verifiedExternal: false,
    },
  ];

  const insertUser = db.prepare(
    `INSERT INTO users (id, email, password_hash, full_name, display_name, department, job_title, avatar_url, is_active, email_verified, is_verified_external, mfa_enabled, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?)`
  );
  const insertRole = db.prepare(
    `INSERT INTO user_roles (user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?)`
  );

  for (const u of demoUsers) {
    insertUser.run(
      u.id,
      u.email,
      u.passwordHash ?? null,
      u.fullName,
      u.displayName,
      u.department,
      u.jobTitle,
      u.avatarUrl,
      u.verifiedExternal ? 1 : 0,
      u.mfaEnabled ? 1 : 0,
      daysAgo(30)
    );
    for (const r of u.roles) {
      insertRole.run(u.id, r, '11111111-1111-4111-8111-111111111101', daysAgo(30));
    }
  }

  // Policy settings (NFR-16)
  const policies: Array<[string, unknown]> = [
    ['triage_target_high_min', 60],
    ['triage_target_other_min', 240],
    ['escalation_critical_min', 15],
    ['escalation_high_min', 60],
    ['retention_days', 365],
    ['evidence_max_mb', 10],
    ['evidence_allowed_types', ['pdf', 'png', 'jpg', 'jpeg', 'txt', 'log', 'csv', 'pcap', 'eml', 'zip']],
    ['review_due_days', 14],
    ['duplicate_window_minutes', 120],
    ['idle_timeout_min', 15],
    ['ai_enabled', true],
    ['assistant_enabled', true],
    ['passkeys_enabled', true],
    ['maintenance_read_only', false],
  ];
  const insertPolicy = db.prepare(
    'INSERT INTO policy_settings (key, value_json, updated_by, updated_at) VALUES (?, ?, ?, ?)'
  );
  for (const [k, v] of policies) {
    insertPolicy.run(k, JSON.stringify(v), '11111111-1111-4111-8111-111111111101', daysAgo(15));
  }

  // Connectors (6 external simulated interfaces EI-01..EI-08)
  const connectors: Array<[string, string, string, number, string, string]> = [
    ['siem', 'SIEM Event Collector', 'Inbound → CIMS', 1, 'ok', hoursAgo(1)],
    ['firewall', 'Firewall / IDS / IPS', 'Bidirectional ↔ CIMS', 1, 'ok', hoursAgo(2)],
    ['email_gateway', 'Email Security Gateway', 'Inbound → CIMS', 1, 'ok', hoursAgo(3)],
    ['threat_intel', 'Threat Intelligence Service', 'Outbound ← CIMS', 1, 'ok', hoursAgo(1)],
    ['notifier', 'Notification Dispatch Gateway', 'Outbound ← CIMS', 1, 'ok', hoursAgo(0.5)],
    ['backup_recovery', 'Backup & Recovery Vault', 'Bidirectional ↔ CIMS', 1, 'ok', hoursAgo(4)],
  ];
  const insertConn = db.prepare(
    'INSERT INTO connectors (name, label, direction, enabled, secret_hash, last_seen_at, status, simulated) VALUES (?, ?, ?, ?, ?, ?, ?, 1)'
  );
  for (const [name, label, dir, enabled, status, lastSeen] of connectors) {
    insertConn.run(name, label, dir, enabled, sha256Hex(`demo-connector-${name}`), lastSeen, status);
  }

  // Seed 42 realistic synthetic incidents across all statuses, severities, categories
  const insertInc = db.prepare(`
    INSERT INTO incidents (
      id, display_id, title, description, category, severity, suggested_severity, status,
      affected_asset, discovery_time, contact_info, source_type, external_ref, source_timestamp,
      reporter_id, is_confidential, owner_id, owner_team, triage_due_at, triaged_at, closed_at,
      involves_regulated_data, legal_impact, duplicate_of, rejection_reason, idempotency_key, row_version, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
  `);

  const insertHist = db.prepare(
    'INSERT INTO incident_status_history (id, incident_id, from_status, to_status, actor_id, reason, at) VALUES (?, ?, ?, ?, ?, ?, ?)'
  );

  const adminId = '11111111-1111-4111-8111-111111111101';
  const analystId = '11111111-1111-4111-8111-111111111102';
  const ir1 = '11111111-1111-4111-8111-111111111103';
  const ir2 = '11111111-1111-4111-8111-111111111104';
  const cisoId = '11111111-1111-4111-8111-111111111105';
  const emp1 = '11111111-1111-4111-8111-111111111108';
  const emp2 = '11111111-1111-4111-8111-111111111109';
  const ext1 = '11111111-1111-4111-8111-111111111110';

  interface SeedInc {
    idx: number;
    title: string;
    desc: string;
    cat: IncidentCategory;
    sev: SeverityLevel | null;
    sugSev: SeverityLevel | null;
    status: IncidentStatus;
    asset: string;
    src: SourceType;
    reporter: string;
    conf?: boolean;
    owner?: string | null;
    team?: string | null;
    createdH: number;
    triageDueH?: number; // positive = future, negative = overdue
    regData?: boolean;
    legal?: boolean;
    dupOfIdx?: number;
    rejReason?: string;
    extRef?: string;
  }

  const seedIncidents: SeedInc[] = [
    {
      idx: 1,
      title: 'Suspicious OAuth consent prompt targeting Finance payroll portal',
      desc: 'Multiple payroll operators reported receiving an urgent vendor-update email requesting OAuth permission grants on the IndusGrid payroll application. Two users clicked the link before closing the tab.',
      cat: 'phishing',
      sev: 'critical',
      sugSev: 'critical',
      status: 'investigating',
      asset: 'payroll-sso.indusgrid.internal',
      src: 'user',
      reporter: emp1,
      owner: ir1,
      team: 'CSIRT Alpha',
      createdH: 6,
      regData: true,
      legal: true,
    },
    {
      idx: 2,
      title: 'SIEM alert: Repeated privilege escalation attempts on SCADA jump host',
      desc: 'Automated SIEM correlation detected 47 failed sudo elevation events followed by an unusual PowerShell encoded command on jump host scada-jmp-02 within 4 minutes.',
      cat: 'unauthorized_access',
      sev: 'critical',
      sugSev: 'critical',
      status: 'contained',
      asset: 'scada-jmp-02.ot.indusgrid',
      src: 'siem',
      reporter: analystId,
      owner: ir2,
      team: 'OT Security',
      createdH: 14,
      extRef: 'SIEM-CORR-88412',
    },
    {
      idx: 3,
      title: 'Confidential workplace cyber-harassment and credential coercion report',
      desc: 'Employee reported receiving anonymous threatening messages on internal chat demanding shared system credentials and threatening personal disclosure. Reporter requested strict identity protection.',
      cat: 'policy_violation',
      sev: 'high',
      sugSev: 'high',
      status: 'assigned',
      asset: 'collab-chat.indusgrid.internal',
      src: 'user',
      reporter: emp2,
      conf: true,
      owner: ir1,
      team: 'Trust & Insider Risk',
      createdH: 10,
      legal: true,
    },
    {
      idx: 4,
      title: 'Overdue triage: Malicious macro attachment bypassed mail filter',
      desc: 'User received an invoice ZIP containing a macro-enabled spreadsheet on the regional billing workstation. Workstation remained online overnight.',
      cat: 'malware',
      sev: null,
      sugSev: 'high',
      status: 'reported',
      asset: 'fin-ws-044.indusgrid.internal',
      src: 'email_gateway',
      reporter: analystId,
      createdH: 5,
      triageDueH: -3,
      extRef: 'ESG-MSG-51029',
    },
    {
      idx: 5,
      title: 'Overdue triage: Outbound C2 beaconing pattern from telemetry gateway',
      desc: 'Firewall IPS signature flagged periodic encrypted beacons toward an uncategorized external IP on TCP 8443 from telemetry-gw-07.',
      cat: 'malware',
      sev: null,
      sugSev: 'critical',
      status: 'triage',
      asset: 'telemetry-gw-07.indusgrid',
      src: 'firewall',
      reporter: analystId,
      createdH: 3,
      triageDueH: -2,
      extRef: 'FW-IPS-90341',
    },
    {
      idx: 6,
      title: 'Duplicate report: Payroll OAuth phishing lure received by HR team',
      desc: 'Second report of the same vendor-update OAuth phishing email reaching HR operations mailboxes referencing payroll-sso.indusgrid.internal.',
      cat: 'phishing',
      sev: 'medium',
      sugSev: 'high',
      status: 'triage',
      asset: 'payroll-sso.indusgrid.internal',
      src: 'user',
      reporter: emp2,
      createdH: 5.2,
      triageDueH: 2,
      dupOfIdx: 1,
    },
    {
      idx: 7,
      title: 'Customer meter export archive found on misconfigured staging bucket',
      desc: 'Security audit script identified read-accessible CSV exports containing masked customer meter identifiers and billing metadata on staging object storage.',
      cat: 'data_breach',
      sev: 'critical',
      sugSev: 'critical',
      status: 'resolved',
      asset: 's3-staging-meter-exports',
      src: 'user',
      reporter: ext1,
      owner: ir2,
      team: 'Cloud Response',
      createdH: 36,
      regData: true,
      legal: true,
    },
    {
      idx: 8,
      title: 'Ransomware pre-cursor binary quarantined on substation laptop',
      desc: 'Endpoint detection isolated an unsigned loader binary attempting volume shadow copy enumeration on field engineer laptop sub-lap-19.',
      cat: 'malware',
      sev: 'critical',
      sugSev: 'critical',
      status: 'closed',
      asset: 'sub-lap-19.indusgrid.internal',
      src: 'siem',
      reporter: analystId,
      owner: ir1,
      team: 'CSIRT Alpha',
      createdH: 480, // 20 days ago -> review overdue!
    },
    {
      idx: 9,
      title: 'SYN flood spike saturating customer outage status portal',
      desc: 'External volumetric traffic surge degraded TLS handshakes on the public outage status portal for 22 minutes before edge scrubbing engaged.',
      cat: 'denial_of_service',
      sev: 'high',
      sugSev: 'high',
      status: 'closed',
      asset: 'outage-portal.indusgrid.pk',
      src: 'firewall',
      reporter: analystId,
      owner: ir2,
      team: 'Network Defense',
      createdH: 180,
      extRef: 'FW-DOS-77102',
    },
    {
      idx: 10,
      title: 'False alarm: Authorized vulnerability scan flagged as brute force',
      desc: 'Scheduled quarterly internal vulnerability scanner triggered SSH authentication failure threshold on staging API gateway.',
      cat: 'unauthorized_access',
      sev: 'low',
      sugSev: 'medium',
      status: 'rejected',
      asset: 'api-gw-stage-01',
      src: 'siem',
      reporter: analystId,
      createdH: 48,
      rejReason: 'Verified with IT change ticket CHG-2026-419: authorized scheduled scanner IP 10.24.8.14.',
    },
    {
      idx: 11,
      title: 'Confidential expense invoice tampering suspicion in Procurement',
      desc: 'Internal reporter flagged altered vendor bank routing attachments submitted under an executive approval thread.',
      cat: 'policy_violation',
      sev: 'high',
      sugSev: 'high',
      status: 'investigating',
      asset: 'erp-procure.indusgrid.internal',
      src: 'user',
      reporter: emp1,
      conf: true,
      owner: ir1,
      team: 'Fraud & Trust',
      createdH: 22,
      regData: true,
    },
    {
      idx: 12,
      title: 'External partner reported expired API signing key warning',
      desc: 'Grid telemetry contractor reported anomalous 401 signatures and potential key reuse on partner webhook gateway.',
      cat: 'unauthorized_access',
      sev: 'medium',
      sugSev: 'medium',
      status: 'investigating',
      asset: 'partner-webhook-gw.indusgrid',
      src: 'user',
      reporter: ext1,
      owner: ir2,
      team: 'Cloud Response',
      createdH: 28,
    },
  ];

  // Add 30 additional synthetic incidents across categories/statuses/days for rich 30/90-day charts & NFR-10 scale
  const extraCategories: IncidentCategory[] = [
    'phishing',
    'malware',
    'unauthorized_access',
    'data_breach',
    'denial_of_service',
    'policy_violation',
    'other',
  ];
  const extraStatuses: IncidentStatus[] = ['reported', 'triage', 'assigned', 'investigating', 'contained', 'resolved', 'closed'];
  const extraSevs: SeverityLevel[] = ['low', 'medium', 'high', 'critical'];
  const extraSources: SourceType[] = ['user', 'siem', 'firewall', 'email_gateway'];

  for (let i = 13; i <= 42; i++) {
    const cat = extraCategories[i % extraCategories.length];
    const st = extraStatuses[i % extraStatuses.length];
    const sev = st === 'reported' ? null : extraSevs[(i + 1) % extraSevs.length];
    const src = extraSources[i % extraSources.length];
    const owner = ['assigned', 'investigating', 'contained', 'resolved', 'closed'].includes(st)
      ? i % 2 === 0
        ? ir1
        : ir2
      : null;
    seedIncidents.push({
      idx: i,
      title: `Synthetic ${cat.replace('_', ' ')} event on regional node node-${String(i).padStart(2, '0')}`,
      desc: `Sample synthetic incident record #${i} generated for TriageX capacity and trend demonstration across IndusGrid regional grid assets.`,
      cat,
      sev,
      sugSev: extraSevs[(i + 1) % extraSevs.length],
      status: st,
      asset: `grid-node-${String(i).padStart(2, '0')}.indusgrid.internal`,
      src,
      reporter: i % 3 === 0 ? ext1 : emp1,
      owner,
      team: owner === ir1 ? 'CSIRT Alpha' : owner === ir2 ? 'Cloud Response' : null,
      createdH: 48 + i * 26,
      triageDueH: st === 'reported' ? 3 : 1,
      regData: cat === 'data_breach',
    });
  }

  const idxToId = new Map<number, string>();
  for (const s of seedIncidents) {
    const id = `22222222-2222-4222-8222-${String(s.idx).padStart(12, '0')}`;
    idxToId.set(s.idx, id);
  }

  for (const s of seedIncidents) {
    const id = idxToId.get(s.idx)!;
    const displayId = `INC-2026-${String(s.idx).padStart(6, '0')}`;
    const createdAt = hoursAgo(s.createdH);
    const discoveryTime = hoursAgo(s.createdH + 0.5);
    const triageDueAt =
      s.triageDueH !== undefined
        ? hoursFromNow(s.triageDueH)
        : new Date(new Date(createdAt).getTime() + (s.sev === 'critical' || s.sev === 'high' ? 60 : 240) * 60_000).toISOString();
    const triagedAt = s.status !== 'reported' ? hoursAgo(Math.max(0.2, s.createdH - 0.3)) : null;
    const closedAt = s.status === 'closed' ? hoursAgo(Math.max(0.1, s.createdH - 6)) : null;

    insertInc.run(
      id,
      displayId,
      s.title,
      s.desc,
      s.cat,
      s.sev,
      s.sugSev,
      s.status,
      s.asset,
      discoveryTime,
      'soc-desk@indusgrid-demo.example',
      s.src,
      s.extRef ?? null,
      s.src !== 'user' ? discoveryTime : null,
      s.reporter,
      s.conf ? 1 : 0,
      s.owner ?? null,
      s.team ?? null,
      triageDueAt,
      triagedAt,
      closedAt,
      s.regData ? 1 : 0,
      s.legal ? 1 : 0,
      s.dupOfIdx ? idxToId.get(s.dupOfIdx)! : null,
      s.rejReason ?? null,
      `seed-idem-${s.idx}`,
      createdAt
    );

    insertHist.run(
      crypto.randomUUID(),
      id,
      null,
      'reported',
      s.reporter,
      'Initial incident intake recorded.',
      createdAt
    );
    if (s.status !== 'reported') {
      insertHist.run(
        crypto.randomUUID(),
        id,
        'reported',
        s.status,
        s.owner ?? analystId,
        s.rejReason ?? 'Lifecycle progressed during synthetic demo baseline.',
        triagedAt ?? createdAt
      );
    }
  }

  // Assignments, notes, actions, recovery, closures, reviews, legal decisions, escalations, threat lookups
  const inc1 = idxToId.get(1)!;
  const inc2 = idxToId.get(2)!;
  const inc3 = idxToId.get(3)!;
  const inc7 = idxToId.get(7)!;
  const inc8 = idxToId.get(8)!;
  const inc9 = idxToId.get(9)!;

  db.prepare(
    'INSERT INTO incident_assignments (id, incident_id, assignee_user_id, assignee_team, assigned_by, reason, at) VALUES (?, ?, ?, ?, ?, ?, ?)'
  ).run(crypto.randomUUID(), inc1, ir1, 'CSIRT Alpha', analystId, 'Critical OAuth phishing targeting payroll requires immediate CSIRT response.', hoursAgo(5.5));

  db.prepare(
    'INSERT INTO incident_notes (id, incident_id, author_id, kind, body, at) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(
    crypto.randomUUID(),
    inc1,
    ir1,
    'investigation',
    'Reviewed Entra/SSO sign-in telemetry for payroll-sso.indusgrid.internal. Two suspicious OAuth consent tokens detected; awaiting firewall egress block approval.',
    hoursAgo(4)
  );

  // Pending live-system action approval for INC-2026-000001 (BR-18)
  db.prepare(
    `INSERT INTO response_actions (id, incident_id, type, description, affects_live_system, requested_by, approval_status, simulated, created_at)
     VALUES (?, ?, 'containment', 'Block malicious OAuth callback domain and revoke active payroll SSO refresh tokens (SIMULATED)', 1, ?, 'pending', 1, ?)`
  ).run(crypto.randomUUID(), inc1, ir1, hoursAgo(3));

  // Containment + approved live action for INC-2026-000002
  db.prepare(
    `INSERT INTO response_actions (id, incident_id, type, description, affects_live_system, requested_by, approval_status, approved_by, approved_at, outcome, simulated, created_at)
     VALUES (?, ?, 'containment', 'Isolate SCADA jump host scada-jmp-02 on VLAN 40 via Firewall/IPS connector (SIMULATED)', 1, ?, 'simulated_executed', ?, ?, 'SIMULATED: Host isolation rule applied on firewall policy fw-ot-40.', 1, ?)`
  ).run(crypto.randomUUID(), inc2, ir2, cisoId, hoursAgo(11), hoursAgo(12));

  // Remediation + verified recovery for INC-2026-000007 (Resolved -> ready for CISO close!)
  db.prepare(
    `INSERT INTO response_actions (id, incident_id, type, description, affects_live_system, requested_by, approval_status, approved_by, approved_at, outcome, simulated, created_at)
     VALUES (?, ?, 'containment', 'Revoked public ACL on s3-staging-meter-exports and rotated bucket access keys', 0, ?, 'approved', ?, ?, 'Public read policy removed.', 1, ?)`
  ).run(crypto.randomUUID(), inc7, ir2, cisoId, hoursAgo(28), hoursAgo(30));

  db.prepare(
    `INSERT INTO response_actions (id, incident_id, type, description, affects_live_system, requested_by, approval_status, approved_by, approved_at, outcome, simulated, created_at)
     VALUES (?, ?, 'remediation', 'Enforced organization-wide private bucket policy and purged staging CSV exports', 0, ?, 'approved', ?, ?, 'Bucket hardened and verified empty.', 1, ?)`
  ).run(crypto.randomUUID(), inc7, ir2, cisoId, hoursAgo(20), hoursAgo(22));

  db.prepare(
    `INSERT INTO recovery_results (id, incident_id, source, status, system_name, entered_by, notes, created_at)
     VALUES (?, ?, 'backup_system', 'verified_success', 's3-staging-meter-exports', ?, 'Automated integrity check passed after ACL hardening.', ?)`
  ).run(crypto.randomUUID(), inc7, adminId, hoursAgo(18));

  // Closure + overdue post-incident review on INC-2026-000008 (Closed 19 days ago)
  db.prepare(
    `INSERT INTO response_actions (id, incident_id, type, description, affects_live_system, requested_by, approval_status, approved_by, approved_at, outcome, simulated, created_at)
     VALUES (?, ?, 'containment', 'Quarantined sub-lap-19 endpoint', 0, ?, 'approved', ?, ?, 'Endpoint isolated.', 1, ?)`
  ).run(crypto.randomUUID(), inc8, ir1, cisoId, daysAgo(19.5), daysAgo(19.8));

  db.prepare(
    `INSERT INTO response_actions (id, incident_id, type, description, affects_live_system, requested_by, approval_status, approved_by, approved_at, outcome, simulated, created_at)
     VALUES (?, ?, 'remediation', 'Re-imaged substation laptop and rotated local admin credentials', 0, ?, 'approved', ?, ?, 'Clean OS image deployed.', 1, ?)`
  ).run(crypto.randomUUID(), inc8, ir1, cisoId, daysAgo(19.2), daysAgo(19.4));

  db.prepare(
    `INSERT INTO recovery_results (id, incident_id, source, status, system_name, entered_by, notes, created_at)
     VALUES (?, ?, 'backup_system', 'verified_success', 'sub-lap-19.indusgrid.internal', ?, 'Verified clean baseline.', ?)`
  ).run(crypto.randomUUID(), inc8, adminId, daysAgo(19.1));

  db.prepare(
    `INSERT INTO closures (id, incident_id, summary, root_cause, verification_result, closed_by, closed_at)
     VALUES (?, ?, 'Endpoint quarantined, wiped, and restored from golden image.', 'Phishing USB drop loaded unsigned binary.', 'Backup/Recovery verification confirmed clean checksum.', ?, ?)`
  ).run(crypto.randomUUID(), inc8, cisoId, daysAgo(19));

  db.prepare(
    `INSERT INTO post_incident_reviews (id, incident_id, due_at, completed_at, body, author_id)
     VALUES (?, ?, ?, NULL, NULL, NULL)`
  ).run(crypto.randomUUID(), inc8, daysAgo(5)); // Overdue!

  // Closed + completed review for INC-2026-000009
  db.prepare(
    `INSERT INTO closures (id, incident_id, summary, root_cause, verification_result, closed_by, closed_at)
     VALUES (?, ?, 'Edge rate-limiting absorbed SYN flood without data loss.', 'Unauthenticated volumetric flood from botnet ASNs.', 'Portal uptime verified 100% post-mitigation.', ?, ?)`
  ).run(crypto.randomUUID(), inc9, cisoId, daysAgo(6));

  db.prepare(
    `INSERT INTO post_incident_reviews (id, incident_id, due_at, completed_at, body, author_id)
     VALUES (?, ?, ?, ?, 'Tuned BGP edge scrubbing thresholds and updated NOC runbook.', ?)`
  ).run(crypto.randomUUID(), inc9, hoursFromNow(180), daysAgo(4), cisoId);

  // Legal decision pending on INC-2026-000001 and completed on INC-2026-000007
  db.prepare(
    `INSERT INTO legal_notification_decisions (id, incident_id, notification_needed, decided_by, decided_at, note)
     VALUES (?, ?, 0, ?, ?, 'Staging bucket contained masked synthetic identifiers only; no external statutory notification required.')`
  ).run(crypto.randomUUID(), inc7, cisoId, hoursAgo(16));

  // Escalations (FR-17)
  db.prepare(
    `INSERT INTO escalations (id, incident_id, level, due_at, acknowledged_at, acknowledged_by, escalated_at)
     VALUES (?, ?, 'critical', ?, NULL, NULL, ?)`
  ).run(crypto.randomUUID(), inc1, hoursAgo(5.7), hoursAgo(5.6));
  db.prepare(
    `INSERT INTO escalations (id, incident_id, level, due_at, acknowledged_at, acknowledged_by, escalated_at)
     VALUES (?, ?, 'high', ?, NULL, NULL, NULL)`
  ).run(crypto.randomUUID(), inc3, hoursFromNow(0.4));

  // Threat intel lookups (FR-29)
  db.prepare(
    `INSERT INTO threat_lookups (id, incident_id, indicator, indicator_type, reputation, category, source, retrieved_at)
     VALUES (?, ?, 'login-payroll-verify.example', 'domain', 'malicious', 'Credential Phishing', 'Simulated ThreatIntel Feed', ?)`
  ).run(crypto.randomUUID(), inc1, hoursAgo(4.5));

  // Evidence items (5 real synthetic evidence files on disk with matching SHA-256!)
  const evidenceFixtures = [
    {
      incidentId: inc1,
      name: 'payroll_oauth_headers.eml',
      mime: 'message/rfc822',
      content: 'From: vendor-update@login-payroll-verify.example\nSubject: Urgent Payroll OAuth Re-consent\nX-Originating-IP: 198.51.100.44\n',
      uploader: emp1,
      restricted: 0,
    },
    {
      incidentId: inc1,
      name: 'sso_audit_excerpt.csv',
      mime: 'text/csv',
      content: 'timestamp,user,app,event\n2026-12-18T03:12:00Z,hamza.siddiqui,payroll-sso,oauth_consent_prompt\n',
      uploader: ir1,
      restricted: 1,
    },
    {
      incidentId: inc2,
      name: 'scada_jmp_02_sudo.log',
      mime: 'text/plain',
      content: 'Dec 18 02:14:01 scada-jmp-02 sudo: pam_unix(sudo:auth): authentication failure; user=maint_svc\n',
      uploader: analystId,
      restricted: 1,
    },
    {
      incidentId: inc3,
      name: 'chat_threat_transcript.txt',
      mime: 'text/plain',
      content: '[Synthetic redacted transcript] Sender coerced recipient for payroll VPN token.\n',
      uploader: emp2,
      restricted: 1,
    },
    {
      incidentId: inc7,
      name: 'bucket_acl_snapshot.txt',
      mime: 'text/plain',
      content: 'Bucket: s3-staging-meter-exports\nACL: Private (remediated)\nVerification: Clean\n',
      uploader: ir2,
      restricted: 0,
    },
  ];

  const insertEvidence = db.prepare(
    `INSERT INTO evidence (id, incident_id, storage_name, original_name, mime, size_bytes, sha256, uploader_id, uploaded_at, restricted)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insertEvLog = db.prepare(
    `INSERT INTO evidence_access_log (id, evidence_id, user_id, action, at, hash_verified) VALUES (?, ?, ?, ?, ?, 1)`
  );

  for (const ef of evidenceFixtures) {
    const evId = crypto.randomUUID();
    const ext = ef.name.split('.').pop()!;
    const storageName = `${evId}.${ext}`;
    const fullPath = path.join(EVIDENCE_DIR, storageName);
    const buf = Buffer.from(ef.content, 'utf8');
    fs.writeFileSync(fullPath, buf);
    const digest = sha256Hex(buf);
    insertEvidence.run(evId, ef.incidentId, storageName, ef.name, ef.mime, buf.length, digest, ef.uploader, hoursAgo(4), ef.restricted);
    insertEvLog.run(crypto.randomUUID(), evId, ef.uploader, 'uploaded', hoursAgo(4));
  }

  // Notifications (including 2 failed deliveries so retry UI is testable!)
  const insertNotif = db.prepare(
    `INSERT INTO notifications (id, incident_id, recipient_id, event, message, channel, status, attempts, last_error_safe, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  insertNotif.run(
    crypto.randomUUID(),
    inc1,
    cisoId,
    'critical_incident_alert',
    'Critical incident INC-2026-000001 requires CISO acknowledgement.',
    'in_app',
    'delivered',
    1,
    null,
    hoursAgo(5.8)
  );
  insertNotif.run(
    crypto.randomUUID(),
    inc1,
    cisoId,
    'escalation_triggered',
    'Escalation triggered for unacknowledged Critical incident INC-2026-000001.',
    'email',
    'failed',
    2,
    'Simulated mail relay timeout (5s)',
    hoursAgo(5.5)
  );
  insertNotif.run(
    crypto.randomUUID(),
    inc3,
    ir1,
    'incident_assigned',
    'You were assigned incident INC-2026-000003.',
    'in_app',
    'delivered',
    1,
    null,
    hoursAgo(9)
  );
  insertNotif.run(
    crypto.randomUUID(),
    inc7,
    ext1,
    'status_changed',
    'Your report INC-2026-000007 is now Resolved.',
    'email',
    'failed',
    1,
    'External relay temporarily unavailable',
    hoursAgo(17)
  );

  // Handoff ticket for System Admin
  db.prepare(
    `INSERT INTO handoff_tickets (id, user_id, user_email, summary, status, created_at)
     VALUES (?, ?, ?, ?, 'open', ?)`
  ).run(
    crypto.randomUUID(),
    emp2,
    'sana.noor@indusgrid-demo.example',
    'User requested help enrolling a secondary authenticator device for two-step verification.',
    hoursAgo(6)
  );

  // Initial hash-chained audit entries
  appendAuditLog({
    actorId: adminId,
    actorType: 'system',
    action: 'workspace_initialized',
    targetType: 'system',
    targetId: 'indusgrid-cims',
    outcome: 'success',
    reason: 'Initial synthetic workspace baseline created.',
    at: daysAgo(15),
  });
  appendAuditLog({
    actorId: analystId,
    actorType: 'user',
    action: 'incident_triaged',
    targetType: 'incident',
    targetId: inc1,
    outcome: 'success',
    reason: 'Classified as Critical phishing targeting Finance payroll SSO.',
    at: hoursAgo(5.8),
  });
  appendAuditLog({
    actorId: cisoId,
    actorType: 'user',
    action: 'live_action_approved',
    targetType: 'response_action',
    targetId: inc2,
    outcome: 'success',
    reason: 'Approved SIMULATED SCADA jump host isolation.',
    at: hoursAgo(11),
  });
}

function seedThreatFeedIfEmpty(): void {
  const countRow = db.prepare('SELECT COUNT(*) as c FROM threat_feed_events').get() as { c: number };
  if (countRow.c > 0) return;

  const findIncidentByDisplay = (displayId: string): string | null => {
    const row = db.prepare('SELECT id FROM incidents WHERE display_id = ?').get(displayId) as { id: string } | undefined;
    return row?.id ?? null;
  };

  const now = Date.now();
  const minsAgo = (m: number) => new Date(now - m * 60_000).toISOString();

  const inc1Id = findIncidentByDisplay('INC-2026-000001');
  const inc2Id = findIncidentByDisplay('INC-2026-000002');
  const inc6Id = findIncidentByDisplay('INC-2026-000006');

  const seeds: Array<{
    incidentId: string | null;
    indicator: string;
    indicatorType: 'ip' | 'domain' | 'url' | 'sha256';
    reputation: 'malicious' | 'suspicious' | 'clean' | 'unknown';
    confidence: number;
    severity: 'critical' | 'high' | 'medium' | 'low';
    category: string;
    source: string;
    observedAt: string;
  }> = [
    {
      incidentId: inc1Id,
      indicator: 'login-payroll-verify.example',
      indicatorType: 'domain',
      reputation: 'malicious',
      confidence: 96,
      severity: 'critical',
      category: 'Credential Phishing Infrastructure',
      source: 'Simulated ThreatIntel Stream · PhishTank-Demo',
      observedAt: minsAgo(4),
    },
    {
      incidentId: inc1Id,
      indicator: '198.51.100.44',
      indicatorType: 'ip',
      reputation: 'malicious',
      confidence: 92,
      severity: 'high',
      category: 'OAuth Token Relay / C2 Endpoint',
      source: 'Simulated ThreatIntel Stream · Edge-Sensors',
      observedAt: minsAgo(9),
    },
    {
      incidentId: inc2Id,
      indicator: '203.0.113.78',
      indicatorType: 'ip',
      reputation: 'suspicious',
      confidence: 78,
      severity: 'high',
      category: 'SSH Brute-Force & Jump-Host Probing',
      source: 'Simulated ThreatIntel Stream · OT-DMZ-Watch',
      observedAt: minsAgo(16),
    },
    {
      incidentId: inc6Id,
      indicator: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
      indicatorType: 'sha256',
      reputation: 'malicious',
      confidence: 94,
      severity: 'critical',
      category: 'Signed Invoice Dropper Payload',
      source: 'Simulated ThreatIntel Stream · Sandbox-Detonation',
      observedAt: minsAgo(24),
    },
    {
      incidentId: null,
      indicator: 'https://cdn-stage-update.example/agent/bootstrap.ps1',
      indicatorType: 'url',
      reputation: 'suspicious',
      confidence: 74,
      severity: 'medium',
      category: 'Unverified Script Staging URL',
      source: 'Simulated ThreatIntel Stream · WebProxy-Feed',
      observedAt: minsAgo(37),
    },
    {
      incidentId: null,
      indicator: '192.0.2.155',
      indicatorType: 'ip',
      reputation: 'malicious',
      confidence: 89,
      severity: 'high',
      category: 'Botnet Credential Stuffing Node',
      source: 'Simulated ThreatIntel Stream · Sector-ISAC-Demo',
      observedAt: minsAgo(52),
    },
    {
      incidentId: null,
      indicator: 'telemetry-collector.indusgrid-demo.example',
      indicatorType: 'domain',
      reputation: 'clean',
      confidence: 99,
      severity: 'low',
      category: 'Verified Internal Infrastructure',
      source: 'Simulated ThreatIntel Stream · Allowlist-Sync',
      observedAt: minsAgo(75),
    },
    {
      incidentId: null,
      indicator: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      indicatorType: 'sha256',
      reputation: 'suspicious',
      confidence: 65,
      severity: 'medium',
      category: 'Anomalous Unsigned Utility Binary',
      source: 'Simulated ThreatIntel Stream · EDR-Telemetry',
      observedAt: minsAgo(110),
    },
  ];

  const stmt = db.prepare(
    `INSERT INTO threat_feed_events (id, incident_id, indicator, indicator_type, reputation, confidence, severity, category, source, observed_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const s of seeds) {
    stmt.run(
      crypto.randomUUID(),
      s.incidentId,
      s.indicator,
      s.indicatorType,
      s.reputation,
      s.confidence,
      s.severity,
      s.category,
      s.source,
      s.observedAt
    );
  }
}

function seedThreatVectorsIfEmpty(): void {
  const countRow = db.prepare('SELECT COUNT(*) as c FROM threat_vectors').get() as { c: number };
  if (countRow.c > 0) return;

  const findIncidentByDisplay = (displayId: string): string | null => {
    const row = db.prepare('SELECT id FROM incidents WHERE display_id = ?').get(displayId) as { id: string } | undefined;
    return row?.id ?? null;
  };

  const now = Date.now();
  const minsAgo = (m: number) => new Date(now - m * 60_000).toISOString();

  const inc1Id = findIncidentByDisplay('INC-2026-000001');
  const inc2Id = findIncidentByDisplay('INC-2026-000002');
  const inc6Id = findIncidentByDisplay('INC-2026-000006');
  const inc9Id = findIncidentByDisplay('INC-2026-000009');

  const seeds: Array<{
    incidentId: string | null;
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
    observedAt: string;
  }> = [
    {
      incidentId: inc1Id,
      originCity: 'Frankfurt',
      originCountry: 'Germany',
      originCode: 'DE',
      originLat: 50.1109,
      originLon: 8.6821,
      targetSite: 'Karachi HQ',
      targetLat: 24.8607,
      targetLon: 67.0011,
      attackVector: 'OAuth Credential Phishing Relay',
      category: 'phishing',
      severity: 'critical',
      protocol: 'HTTPS / 443',
      eventCount: 142,
      blockedRate: 88,
      sourceIp: '198.51.100.44',
      observedAt: minsAgo(3),
    },
    {
      incidentId: inc2Id,
      originCity: 'Singapore',
      originCountry: 'Singapore',
      originCode: 'SG',
      originLat: 1.3521,
      originLon: 103.8198,
      targetSite: 'Lahore SCADA Node',
      targetLat: 31.5204,
      targetLon: 74.3587,
      attackVector: 'SSH Jump-Host Privilege Probe',
      category: 'unauthorized_access',
      severity: 'high',
      protocol: 'SSH / 22',
      eventCount: 89,
      blockedRate: 97,
      sourceIp: '203.0.113.78',
      observedAt: minsAgo(11),
    },
    {
      incidentId: inc9Id,
      originCity: 'Ashburn',
      originCountry: 'United States',
      originCode: 'US',
      originLat: 39.0438,
      originLon: -77.4874,
      targetSite: 'Islamabad Edge Gateway',
      targetLat: 33.6844,
      targetLon: 73.0479,
      attackVector: 'SYN/UDP Volumetric Edge Flood',
      category: 'denial_of_service',
      severity: 'high',
      protocol: 'UDP / 53',
      eventCount: 1240,
      blockedRate: 99,
      sourceIp: '192.0.2.155',
      observedAt: minsAgo(19),
    },
    {
      incidentId: inc6Id,
      originCity: 'Sao Paulo',
      originCountry: 'Brazil',
      originCode: 'BR',
      originLat: -23.5505,
      originLon: -46.6333,
      targetSite: 'Karachi HQ',
      targetLat: 24.8607,
      targetLon: 67.0011,
      attackVector: 'Trojan Invoice Dropper C2 Callback',
      category: 'malware',
      severity: 'critical',
      protocol: 'TLS / 8443',
      eventCount: 34,
      blockedRate: 91,
      sourceIp: '198.51.100.119',
      observedAt: minsAgo(28),
    },
    {
      incidentId: null,
      originCity: 'London',
      originCountry: 'United Kingdom',
      originCode: 'GB',
      originLat: 51.5072,
      originLon: -0.1276,
      targetSite: 'Karachi HQ',
      targetLat: 24.8607,
      targetLon: 67.0011,
      attackVector: 'REST API Token Enumeration Sweep',
      category: 'data_breach',
      severity: 'high',
      protocol: 'HTTPS / 443',
      eventCount: 215,
      blockedRate: 95,
      sourceIp: '198.51.100.231',
      observedAt: minsAgo(41),
    },
    {
      incidentId: null,
      originCity: 'Tokyo',
      originCountry: 'Japan',
      originCode: 'JP',
      originLat: 35.6762,
      originLon: 139.6503,
      targetSite: 'Islamabad Edge Gateway',
      targetLat: 33.6844,
      targetLon: 73.0479,
      attackVector: 'Tor Exit SSO Spray Attempt',
      category: 'unauthorized_access',
      severity: 'medium',
      protocol: 'HTTPS / 443',
      eventCount: 64,
      blockedRate: 98,
      sourceIp: '192.0.2.88',
      observedAt: minsAgo(56),
    },
    {
      incidentId: null,
      originCity: 'Sydney',
      originCountry: 'Australia',
      originCode: 'AU',
      originLat: -33.8688,
      originLon: 151.2093,
      targetSite: 'Lahore SCADA Node',
      targetLat: 31.5204,
      targetLon: 74.3587,
      attackVector: 'Modbus TCP Port Reconnaissance',
      category: 'other',
      severity: 'low',
      protocol: 'TCP / 502',
      eventCount: 19,
      blockedRate: 100,
      sourceIp: '203.0.113.204',
      observedAt: minsAgo(78),
    },
    {
      incidentId: null,
      originCity: 'Amsterdam',
      originCountry: 'Netherlands',
      originCode: 'NL',
      originLat: 52.3676,
      originLon: 4.9041,
      targetSite: 'Karachi HQ',
      targetLat: 24.8607,
      targetLon: 67.0011,
      attackVector: 'Ransomware Staging Beacon Check-In',
      category: 'malware',
      severity: 'critical',
      protocol: 'TLS / 443',
      eventCount: 27,
      blockedRate: 96,
      sourceIp: '198.51.100.84',
      observedAt: minsAgo(94),
    },
  ];

  const stmt = db.prepare(
    `INSERT INTO threat_vectors (
       id, incident_id, origin_city, origin_country, origin_code, origin_lat, origin_lon,
       target_site, target_lat, target_lon, attack_vector, category, severity, protocol,
       event_count, blocked_rate, source_ip, observed_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const s of seeds) {
    stmt.run(
      crypto.randomUUID(),
      s.incidentId,
      s.originCity,
      s.originCountry,
      s.originCode,
      s.originLat,
      s.originLon,
      s.targetSite,
      s.targetLat,
      s.targetLon,
      s.attackVector,
      s.category,
      s.severity,
      s.protocol,
      s.eventCount,
      s.blockedRate,
      s.sourceIp,
      s.observedAt
    );
  }
}

export function recordAiInferenceLog(params: {
  feature: 'triage_suggest' | 'incident_summary' | 'support_chat';
  provider: 'gemini' | 'third_party';
  model: string;
  outcome: 'success' | 'failed';
  latencyMs: number;
}): void {
  db.prepare(
    `INSERT INTO ai_inference_logs (id, feature, provider, model, outcome, latency_ms, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(
    crypto.randomUUID(),
    params.feature,
    params.provider,
    params.model.slice(0, 120),
    params.outcome,
    Math.max(0, Math.round(params.latencyMs)),
    new Date().toISOString()
  );
}

export function getDatabaseHealthSummary(): { ok: boolean; tableCount: number } {
  db.prepare('SELECT 1').get();
  const row = db
    .prepare("SELECT COUNT(*) as c FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
    .get() as { c: number };
  return { ok: true, tableCount: Number(row.c) };
}

export function ensurePrivacyAndFirebaseColumns(): void {
  const cols = db.prepare('PRAGMA table_info(users)').all() as Array<{ name: string }>;
  if (!cols.some((c) => c.name === 'firebase_uid')) {
    db.exec('ALTER TABLE users ADD COLUMN firebase_uid TEXT;');
  }
  db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_firebase_uid ON users(firebase_uid) WHERE firebase_uid IS NOT NULL;');
}

export function ensureRateLimitAndOutboxTables(): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS rate_limits (
      key TEXT PRIMARY KEY,
      count INTEGER NOT NULL,
      reset_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_rate_limits_reset_at ON rate_limits(reset_at);
  `);
}

export class SqliteRateLimiter {
  private readonly database: DatabaseSync;
  private checksSincePrune = 0;

  constructor(database: DatabaseSync) {
    this.database = database;
    this.database.exec(`
      CREATE TABLE IF NOT EXISTS rate_limits (
        key TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        reset_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_rate_limits_reset_at ON rate_limits(reset_at);
    `);
  }

  public check(key: string, maxRequests: number, windowMs: number, nowMs = Date.now()): { allowed: boolean; retryAfterSec: number } {
    this.checksSincePrune += 1;
    if (this.checksSincePrune >= 200) {
      this.checksSincePrune = 0;
      this.database.prepare('DELETE FROM rate_limits WHERE reset_at <= ?').run(nowMs);
    }

    this.database.exec('BEGIN IMMEDIATE;');
    try {
      const existing = this.database
        .prepare('SELECT count, reset_at FROM rate_limits WHERE key = ?')
        .get(key) as { count: number; reset_at: number } | undefined;

      if (!existing || existing.reset_at <= nowMs) {
        this.database
          .prepare('INSERT INTO rate_limits (key, count, reset_at) VALUES (?, 1, ?) ON CONFLICT(key) DO UPDATE SET count = 1, reset_at = excluded.reset_at')
          .run(key, nowMs + windowMs);
        this.database.exec('COMMIT;');
        return { allowed: true, retryAfterSec: 0 };
      }

      if (existing.count >= maxRequests) {
        this.database.exec('COMMIT;');
        return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((existing.reset_at - nowMs) / 1000)) };
      }

      this.database.prepare('UPDATE rate_limits SET count = count + 1 WHERE key = ?').run(key);
      this.database.exec('COMMIT;');
      return { allowed: true, retryAfterSec: 0 };
    } catch (err) {
      this.database.exec('ROLLBACK;');
      throw err;
    }
  }
}

initSchema();
ensurePrivacyAndFirebaseColumns();
ensureRateLimitAndOutboxTables();
initAccessGovernanceSchema(db, { enforceGrantsNow: false });
initSecurityOperationsSchema(db);
seedDatabaseIfEmpty();
if (process.env.NODE_ENV !== 'production') {
  seedThreatFeedIfEmpty();
  seedThreatVectorsIfEmpty();
}
seedSecurityOperationsIfEmpty(db);
new SecurityHardeningMigration(db).apply();
new PromptPackMigration(db).apply();
enableStrictGrantEnforcement(db);
flushDatabaseWal();

export const defaultSqliteRateLimiter = new SqliteRateLimiter(db);
export const checkPersistentRateLimit = (key: string, maxRequests: number, windowMs: number) =>
  defaultSqliteRateLimiter.check(key, maxRequests, windowMs);
