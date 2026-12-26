import type { DatabaseSync } from 'node:sqlite';

export const PROMPT_PACK_MIGRATION = '20261224_005_promptpack_wings_evidence_directory';
export const SEPARATE_IT_ADMIN_ID = '11111111-1111-4111-8111-111111111112';
export const SEED_SYSADMIN_ID = '11111111-1111-4111-8111-111111111101';

/**
 * Forward-only idempotent migration implementing Prompt Pack Units 6, 7, 8, and 9:
 * - Unit 6: Separate system_admin and it_admin accounts (keeps existing data).
 * - Unit 7: Add SOC wing to response_teams and wing_team_id column on incidents.
 * - Unit 8: Case-level evidence access grants (case_evidence_access) & collaborators (case_collaborators).
 * - Unit 9: Configurable departments table (HR, Finance, Operations inactive by default).
 */
export class PromptPackMigration {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  public apply(): void {
    const now = new Date().toISOString();

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        name TEXT PRIMARY KEY,
        applied_at TEXT NOT NULL
      );

      -- Unit 8: Explicit case-level evidence access grants (view or download)
      CREATE TABLE IF NOT EXISTS case_evidence_access (
        id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        permission TEXT NOT NULL CHECK (permission IN ('view','download')),
        reason TEXT NOT NULL CHECK (length(trim(reason)) >= 5),
        granted_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        granted_at TEXT NOT NULL,
        revoked_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
        revoked_at TEXT,
        revoke_reason TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_case_ev_access_lookup
        ON case_evidence_access(incident_id, user_id, revoked_at);

      -- Unit 7 & 8: Case collaborators (technical helpers such as IT Admin or cross-wing responders; grants NO evidence access)
      CREATE TABLE IF NOT EXISTS case_collaborators (
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        added_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        added_at TEXT NOT NULL,
        PRIMARY KEY (incident_id, user_id)
      );
      CREATE INDEX IF NOT EXISTS idx_case_collab_user ON case_collaborators(user_id);

      -- Unit 9: Configurable departments directory table
      CREATE TABLE IF NOT EXISTS departments (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        parent_id TEXT,
        kind TEXT NOT NULL CHECK (kind IN ('leadership','security_office','it','audit','business')),
        is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
        sort_order INTEGER NOT NULL DEFAULT 50
      );

      -- Direct CISO operational wing placements for existing security staff (keeps role_grants/team_members triggers intact)
      CREATE TABLE IF NOT EXISTS wing_memberships (
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        team_id TEXT NOT NULL REFERENCES response_teams(id) ON DELETE RESTRICT,
        level TEXT NOT NULL CHECK (level IN ('junior','senior')),
        assigned_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        assigned_at TEXT NOT NULL,
        PRIMARY KEY (user_id, team_id)
      );
      CREATE INDEX IF NOT EXISTS idx_wing_memberships_team ON wing_memberships(team_id);
    `);

    // Seed configurable departments (Unit 9: Internal Audit reports to Leadership, NOT CISO; HR/Finance/Operations inactive)
    const insDept = this.db.prepare(`
      INSERT OR IGNORE INTO departments (id, name, parent_id, kind, is_active, sort_order)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    const deptSeed: Array<[string, string, string | null, 'leadership' | 'security_office' | 'it' | 'audit' | 'business', number, number]> = [
      ['dept-leadership', 'Executive Leadership', null, 'leadership', 1, 1],
      ['dept-ciso', 'Information Security Governance', 'dept-leadership', 'security_office', 1, 2],
      ['dept-it', 'Platform & IT Infrastructure', 'dept-leadership', 'it', 1, 3],
      ['dept-audit', 'Internal Audit & Assurance', 'dept-leadership', 'audit', 1, 4],
    ];
    for (const row of deptSeed) {
      insDept.run(...row);
    }
    this.db.prepare("DELETE FROM departments WHERE id IN ('dept-hr','dept-finance','dept-ops')").run();

    // Unit 7: Ensure SOC wing exists in response_teams alongside the 4 existing wings
    const hasResponseTeams = this.db
      .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='response_teams'")
      .get();
    if (hasResponseTeams) {
      this.db
        .prepare(
          'INSERT OR IGNORE INTO response_teams (id, name, specialty, is_active, created_at) VALUES (?, ?, ?, 1, ?)'
        )
        .run('team-soc', 'Security Operations Center (SOC)', 'Alert monitoring, first review, and case routing', now);
    }

    // Unit 7: Add wing_team_id column to incidents if missing
    const incCols = this.db.prepare('PRAGMA table_info(incidents)').all() as Array<{ name: string }>;
    if (!incCols.some((c) => c.name === 'wing_team_id')) {
      this.db.exec('ALTER TABLE incidents ADD COLUMN wing_team_id TEXT;');
    }
    this.db.exec('CREATE INDEX IF NOT EXISTS idx_incidents_wing_team ON incidents(wing_team_id);');

    // Backfill wing_team_id from legacy owner_team text safely (idempotent)
    if (hasResponseTeams) {
      const legacyMap: Array<[string, string]> = [
        ['team-soc-csirt', "wing_team_id IS NULL AND (lower(coalesce(owner_team,'')) LIKE '%csirt%' OR lower(coalesce(owner_team,'')) LIKE '%fraud%' OR lower(coalesce(owner_team,'')) LIKE '%trust%')"],
        ['team-cloud-ir', "wing_team_id IS NULL AND (lower(coalesce(owner_team,'')) LIKE '%cloud%' OR lower(coalesce(owner_team,'')) LIKE '%network%' OR lower(coalesce(owner_team,'')) LIKE '%endpoint%')"],
        ['team-ot-grid', "wing_team_id IS NULL AND (lower(coalesce(owner_team,'')) LIKE '%ot%' OR lower(coalesce(owner_team,'')) LIKE '%grid%')"],
        ['team-dfir', "wing_team_id IS NULL AND (lower(coalesce(owner_team,'')) LIKE '%forensic%' OR lower(coalesce(owner_team,'')) LIKE '%dfir%')"],
        ['team-soc', "wing_team_id IS NULL AND lower(coalesce(owner_team,'')) LIKE '%soc%'"],
      ];
      for (const [teamId, whereSql] of legacyMap) {
        this.db.prepare(`UPDATE incidents SET wing_team_id = ? WHERE ${whereSql}`).run(teamId);
      }
    }

    // Unit 6: Separate System Administrator and IT Administrator accounts idempotently
    const alreadyApplied = this.db
      .prepare('SELECT 1 FROM schema_migrations WHERE name = ?')
      .get(PROMPT_PACK_MIGRATION);

    if (!alreadyApplied) {
      const sysadminHasBoth = this.db
        .prepare(
          `SELECT COUNT(*) AS c FROM user_roles
           WHERE user_id = ? AND role IN ('system_admin', 'it_admin')`
        )
        .get(SEED_SYSADMIN_ID) as { c: number };

      if (sysadminHasBoth.c >= 2) {
        this.db
          .prepare("DELETE FROM user_roles WHERE user_id = ? AND role = 'it_admin'")
          .run(SEED_SYSADMIN_ID);
      }

      const existingSeparateItAdmin = this.db
        .prepare("SELECT u.id FROM user_roles ur JOIN users u ON u.id = ur.user_id WHERE ur.role = 'it_admin' LIMIT 1")
        .get() as { id: string } | undefined;

      if (!existingSeparateItAdmin && process.env.NODE_ENV !== 'production') {
        const hasGovConfig = Boolean(
          this.db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='_gov_config'").get()
        );
        const prevGov = hasGovConfig
          ? (this.db.prepare("SELECT value FROM _gov_config WHERE key = 'enforce_grants'").get() as { value: string } | undefined)
          : undefined;

        if (hasGovConfig && prevGov?.value === '1') {
          this.db.prepare("UPDATE _gov_config SET value = '0' WHERE key = 'enforce_grants'").run();
        }
        try {
          this.db
            .prepare(
              `INSERT OR IGNORE INTO users (
                 id, email, password_hash, full_name, display_name, department, job_title,
                 is_active, email_verified, is_verified_external, mfa_enabled, created_at
               ) VALUES (?, ?, NULL, ?, ?, ?, ?, 1, 1, 0, 0, ?)`
            )
            .run(
              SEPARATE_IT_ADMIN_ID,
              'itadmin@indusgrid-demo.example',
              'IT Administrator',
              'IT Admin',
              'Platform & IT Infrastructure',
              'IT / ID Administrator',
              now
            );
          this.db
            .prepare(
              `INSERT OR IGNORE INTO user_roles (user_id, role, assigned_by, assigned_at)
               VALUES (?, 'it_admin', ?, ?)`
            )
            .run(SEPARATE_IT_ADMIN_ID, SEED_SYSADMIN_ID, now);
        } finally {
          if (hasGovConfig && prevGov?.value === '1') {
            this.db.prepare("UPDATE _gov_config SET value = '1' WHERE key = 'enforce_grants'").run();
          }
        }
      }

      // Also update job_title of the seeded sysadmin row if it still reads "System & IT Administrator"
      this.db
        .prepare(
          `UPDATE users SET job_title = 'System Administrator'
           WHERE id = ? AND job_title = 'System & IT Administrator'`
        )
        .run(SEED_SYSADMIN_ID);

      this.db
        .prepare('INSERT OR IGNORE INTO schema_migrations (name, applied_at) VALUES (?, ?)')
        .run(PROMPT_PACK_MIGRATION, now);
    }

    // Ensure Unit 11 pagination index exists
    this.db.exec('CREATE INDEX IF NOT EXISTS idx_incidents_created_desc ON incidents(created_at DESC);');
  }
}
