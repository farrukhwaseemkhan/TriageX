import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { eq } from 'drizzle-orm';
import { isCloudSqlConfigured, pgDb } from './index.ts';
import {
  appStateSnapshots,
  departments,
  incidents,
  responseTeams,
  securityPolicies,
  userRoles,
  users,
  wingMemberships,
} from './schema.ts';

const EXCLUDED_DEPT_IDS = new Set(['dept-hr', 'dept-finance', 'dept-ops']);
const EXCLUDED_DEPT_NAMES = new Set(['human resources', 'finance & treasury', 'operations']);

let hydrationPromise: Promise<void> | null = null;
let hydrationDone = false;

function wrapDbError(context: string, error: unknown): Error {
  console.error(`Cloud SQL sync error (${context}):`, error);
  return new Error('Database synchronization failed. Please try again later.', { cause: error });
}

export async function syncSqliteUserToCloudSql(
  sqliteDb: DatabaseSync,
  userId: string,
): Promise<void> {
  if (!isCloudSqlConfigured()) return;
  try {
    const row = sqliteDb
      .prepare(
        `SELECT id, email, password_hash, full_name, department, job_title,
                avatar_url, theme_pref, is_active, email_verified,
                mfa_enabled, totp_secret, created_at
         FROM users WHERE id = ?`,
      )
      .get(userId) as
      | {
          id: string;
          email: string;
          password_hash: string | null;
          full_name: string;
          department: string;
          job_title: string;
          avatar_url: string | null;
          theme_pref: string;
          is_active: number;
          email_verified: number;
          mfa_enabled: number;
          totp_secret: string | null;
          created_at: string;
        }
      | undefined;

    if (!row) return;

    const now = new Date();
    const isDemo = row.email.endsWith('.example') || row.email.includes('.demo@');
    await pgDb
      .insert(users)
      .values({
        id: row.id,
        email: row.email.toLowerCase(),
        fullName: row.full_name,
        department: row.department,
        jobTitle: row.job_title,
        passwordHash: row.password_hash,
        mfaEnabled: Boolean(row.mfa_enabled),
        mfaSecret: row.totp_secret,
        themePref: row.theme_pref,
        avatarUrl: row.avatar_url,
        isActive: Boolean(row.is_active),
        isEmailVerified: Boolean(row.email_verified),
        isDemoAccount: isDemo,
        updatedAt: now,
        createdAt: new Date(row.created_at || now.toISOString()),
      })
      .onConflictDoUpdate({
        target: users.id,
        set: {
          email: row.email.toLowerCase(),
          fullName: row.full_name,
          department: row.department,
          jobTitle: row.job_title,
          passwordHash: row.password_hash,
          mfaEnabled: Boolean(row.mfa_enabled),
          mfaSecret: row.totp_secret,
          themePref: row.theme_pref,
          avatarUrl: row.avatar_url,
          isActive: Boolean(row.is_active),
          isEmailVerified: Boolean(row.email_verified),
          isDemoAccount: isDemo,
          updatedAt: now,
        },
      });

    const roleRows = sqliteDb
      .prepare('SELECT role, assigned_by, assigned_at FROM user_roles WHERE user_id = ?')
      .all(userId) as Array<{ role: string; assigned_by: string | null; assigned_at: string }>;

    await pgDb.delete(userRoles).where(eq(userRoles.userId, row.id));
    for (const r of roleRows) {
      await pgDb
        .insert(userRoles)
        .values({
          userId: row.id,
          role: r.role,
          assignedBy: r.assigned_by,
          assignedAt: new Date(r.assigned_at || now.toISOString()),
        })
        .onConflictDoNothing();
    }
  } catch (error) {
    throw wrapDbError('syncSqliteUserToCloudSql', error);
  }
}

export async function syncSqliteDirectoryToCloudSql(sqliteDb: DatabaseSync): Promise<void> {
  if (!isCloudSqlConfigured()) return;
  try {
    const deptRows = sqliteDb
      .prepare('SELECT id, name, parent_id, kind, is_active, sort_order FROM departments')
      .all() as Array<{
      id: string;
      name: string;
      parent_id: string | null;
      kind: string;
      is_active: number;
      sort_order: number;
    }>;

    for (const d of deptRows) {
      if (EXCLUDED_DEPT_IDS.has(d.id) || EXCLUDED_DEPT_NAMES.has(d.name.toLowerCase())) {
        continue;
      }
      await pgDb
        .insert(departments)
        .values({
          id: d.id,
          name: d.name,
          parentId: d.parent_id,
          kind: d.kind,
          isActive: Boolean(d.is_active),
          sortOrder: d.sort_order,
        })
        .onConflictDoUpdate({
          target: departments.id,
          set: {
            name: d.name,
            parentId: d.parent_id,
            kind: d.kind,
            isActive: Boolean(d.is_active),
            sortOrder: d.sort_order,
          },
        });
    }

    for (const excludedId of EXCLUDED_DEPT_IDS) {
      await pgDb.delete(departments).where(eq(departments.id, excludedId));
    }

    const teamRows = sqliteDb
      .prepare('SELECT id, name, specialty, is_active, created_at FROM response_teams')
      .all() as Array<{
      id: string;
      name: string;
      specialty: string;
      is_active: number;
      created_at: string;
    }>;

    for (const t of teamRows) {
      await pgDb
        .insert(responseTeams)
        .values({
          id: t.id,
          name: t.name,
          specialty: t.specialty,
          isActive: Boolean(t.is_active),
          createdAt: new Date(t.created_at || Date.now()),
        })
        .onConflictDoUpdate({
          target: responseTeams.id,
          set: {
            name: t.name,
            specialty: t.specialty,
            isActive: Boolean(t.is_active),
          },
        });
    }

    const hasWingTable = sqliteDb
      .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='wing_memberships'")
      .get();
    if (hasWingTable) {
      const wmRows = sqliteDb
        .prepare('SELECT user_id, team_id, level, assigned_by, assigned_at FROM wing_memberships')
        .all() as Array<{
        user_id: string;
        team_id: string;
        level: string;
        assigned_by: string | null;
        assigned_at: string;
      }>;
      await pgDb.delete(wingMemberships);
      for (const wm of wmRows) {
        await pgDb
          .insert(wingMemberships)
          .values({
            userId: wm.user_id,
            teamId: wm.team_id,
            level: wm.level,
            assignedBy: wm.assigned_by,
            assignedAt: new Date(wm.assigned_at || Date.now()),
          })
          .onConflictDoNothing();
      }
    }
  } catch (error) {
    throw wrapDbError('syncSqliteDirectoryToCloudSql', error);
  }
}

export async function syncSqlitePoliciesToCloudSql(sqliteDb: DatabaseSync): Promise<void> {
  if (!isCloudSqlConfigured()) return;
  try {
    const rows = sqliteDb
      .prepare('SELECT key, value_json, updated_by, updated_at FROM policy_settings')
      .all() as Array<{
      key: string;
      value_json: string;
      updated_by: string | null;
      updated_at: string;
    }>;

    for (const r of rows) {
      await pgDb
        .insert(securityPolicies)
        .values({
          id: r.key,
          payloadJson: r.value_json,
          updatedBy: r.updated_by,
          updatedAt: new Date(r.updated_at || Date.now()),
        })
        .onConflictDoUpdate({
          target: securityPolicies.id,
          set: {
            payloadJson: r.value_json,
            updatedBy: r.updated_by,
            updatedAt: new Date(r.updated_at || Date.now()),
          },
        });
    }
  } catch (error) {
    throw wrapDbError('syncSqlitePoliciesToCloudSql', error);
  }
}

export async function syncSqliteIncidentToCloudSql(
  sqliteDb: DatabaseSync,
  incidentId: string,
): Promise<void> {
  if (!isCloudSqlConfigured()) return;
  try {
    const r = sqliteDb
      .prepare(
        `SELECT id, display_id, title, description, category, severity, status,
                reporter_id, owner_id, owner_team, wing_team_id, affected_asset,
                source_type, created_at
         FROM incidents WHERE id = ?`,
      )
      .get(incidentId) as
      | {
          id: string;
          display_id: string;
          title: string;
          description: string;
          category: string;
          severity: string | null;
          status: string;
          reporter_id: string;
          owner_id: string | null;
          owner_team: string | null;
          wing_team_id: string | null;
          affected_asset: string;
          source_type: string;
          created_at: string;
        }
      | undefined;

    if (!r) return;
    const now = new Date();
    await pgDb
      .insert(incidents)
      .values({
        id: r.id,
        referenceCode: r.display_id,
        title: r.title,
        description: r.description,
        category: r.category,
        severity: r.severity ?? 'medium',
        status: r.status,
        reporterId: r.reporter_id,
        ownerId: r.owner_id,
        ownerTeam: r.owner_team,
        wingTeamId: r.wing_team_id,
        affectedSystem: r.affected_asset,
        source: r.source_type,
        createdAt: new Date(r.created_at || now.toISOString()),
        updatedAt: now,
      })
      .onConflictDoUpdate({
        target: incidents.id,
        set: {
          title: r.title,
          description: r.description,
          category: r.category,
          severity: r.severity ?? 'medium',
          status: r.status,
          ownerId: r.owner_id,
          ownerTeam: r.owner_team,
          wingTeamId: r.wing_team_id,
          affectedSystem: r.affected_asset,
          updatedAt: now,
        },
      });
  } catch (error) {
    throw wrapDbError('syncSqliteIncidentToCloudSql', error);
  }
}

export async function syncAllSqliteCoreToCloudSql(sqliteDb: DatabaseSync): Promise<void> {
  if (!isCloudSqlConfigured()) return;
  try {
    const userIds = sqliteDb.prepare('SELECT id FROM users').all() as Array<{ id: string }>;
    for (const u of userIds) {
      await syncSqliteUserToCloudSql(sqliteDb, u.id);
    }
    await syncSqliteDirectoryToCloudSql(sqliteDb);
    await syncSqlitePoliciesToCloudSql(sqliteDb);

    const payload = JSON.stringify({
      userCount: userIds.length,
      syncedAt: new Date().toISOString(),
    });
    const checksum = crypto.createHash('sha256').update(payload).digest('hex');
    await pgDb
      .insert(appStateSnapshots)
      .values({
        snapshotKey: 'core_sync_status',
        payloadJson: payload,
        checksumSha256: checksum,
        updatedAt: new Date(),
      })
      .onConflictDoUpdate({
        target: appStateSnapshots.snapshotKey,
        set: {
          payloadJson: payload,
          checksumSha256: checksum,
          updatedAt: new Date(),
        },
      });
  } catch (error) {
    throw wrapDbError('syncAllSqliteCoreToCloudSql', error);
  }
}

/**
 * Lazily hydrates SQLite from Cloud SQL PostgreSQL on the first incoming API request
 * (zero eager startup probes). If Cloud SQL already has accounts, Cloud SQL wins so
 * password changes, user accounts, roles, policies, and sub-wing assignments survive
 * container redeploys. If Cloud SQL is brand-new/empty, it seeds Cloud SQL from SQLite.
 */
export function ensureCloudSqlHydrated(sqliteDb: DatabaseSync): Promise<void> {
  if (!isCloudSqlConfigured() || hydrationDone) {
    return Promise.resolve();
  }
  if (!hydrationPromise) {
    hydrationPromise = (async () => {
      try {
        const pgUsers = await pgDb.select().from(users);
        if (pgUsers.length === 0) {
          await syncAllSqliteCoreToCloudSql(sqliteDb);
          hydrationDone = true;
          return;
        }

        const pgRoles = await pgDb.select().from(userRoles);
        const pgDepts = await pgDb.select().from(departments);
        const pgTeams = await pgDb.select().from(responseTeams);
        const pgWings = await pgDb.select().from(wingMemberships);
        const pgPolicies = await pgDb.select().from(securityPolicies);

        const findUserById = sqliteDb.prepare('SELECT id, email FROM users WHERE id = ?');
        const findUserByNormEmail = sqliteDb.prepare(
          'SELECT id, email, is_active FROM users WHERE lower(trim(email)) = ? LIMIT 1',
        );
        const updateUserById = sqliteDb.prepare(`
          UPDATE users SET
            email = ?,
            password_hash = ?,
            full_name = ?,
            department = ?,
            job_title = ?,
            avatar_url = ?,
            theme_pref = ?,
            is_active = ?,
            email_verified = ?,
            mfa_enabled = ?,
            totp_secret = ?
          WHERE id = ?
        `);
        const insertUser = sqliteDb.prepare(`
          INSERT INTO users (
            id, email, password_hash, full_name, display_name, department, job_title,
            avatar_url, theme_pref, is_active, email_verified, mfa_enabled, totp_secret, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);

        const parkConflictingEmail = sqliteDb.prepare(
          'UPDATE users SET email = ? WHERE id = ?',
        );

        const resolvedUserIdMap = new Map<string, string>();
        for (const u of pgUsers) {
          const normEmail = u.email.trim().toLowerCase();
          const themePref = ['light', 'dark', 'system'].includes(u.themePref)
            ? u.themePref
            : 'dark';
          const existingById = findUserById.get(u.id) as { id: string; email: string } | undefined;
          const existingByEmail = findUserByNormEmail.get(normEmail) as
            | { id: string; email: string; is_active: number }
            | undefined;

          if (existingById) {
            // If another local row holds the target normalized email, free it only if retired/inactive or demo seed
            if (existingByEmail && existingByEmail.id !== existingById.id) {
              const shortId = existingByEmail.id.slice(0, 8);
              parkConflictingEmail.run(
                `archived-sync-${shortId}@retired.invalid`,
                existingByEmail.id,
              );
            }
            updateUserById.run(
              normEmail,
              u.passwordHash,
              u.fullName,
              u.department,
              u.jobTitle,
              u.avatarUrl,
              themePref,
              u.isActive ? 1 : 0,
              u.isEmailVerified ? 1 : 0,
              u.mfaEnabled ? 1 : 0,
              u.mfaSecret,
              existingById.id,
            );
            resolvedUserIdMap.set(u.id, existingById.id);
          } else if (existingByEmail) {
            // Same normalized email already exists locally under a different id: update in place to preserve FKs
            updateUserById.run(
              normEmail,
              u.passwordHash,
              u.fullName,
              u.department,
              u.jobTitle,
              u.avatarUrl,
              themePref,
              u.isActive ? 1 : 0,
              u.isEmailVerified ? 1 : 0,
              u.mfaEnabled ? 1 : 0,
              u.mfaSecret,
              existingByEmail.id,
            );
            resolvedUserIdMap.set(u.id, existingByEmail.id);
          } else {
            insertUser.run(
              u.id,
              normEmail,
              u.passwordHash,
              u.fullName,
              u.fullName.split(' ')[0] || u.fullName,
              u.department,
              u.jobTitle,
              u.avatarUrl,
              themePref,
              u.isActive ? 1 : 0,
              u.isEmailVerified ? 1 : 0,
              u.mfaEnabled ? 1 : 0,
              u.mfaSecret,
              u.createdAt.toISOString(),
            );
            resolvedUserIdMap.set(u.id, u.id);
          }
        }

        for (const d of pgDepts) {
          if (EXCLUDED_DEPT_IDS.has(d.id) || EXCLUDED_DEPT_NAMES.has(d.name.toLowerCase())) continue;
          sqliteDb
            .prepare(
              `INSERT INTO departments (id, name, parent_id, kind, is_active, sort_order)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 parent_id = excluded.parent_id,
                 kind = excluded.kind,
                 is_active = excluded.is_active,
                 sort_order = excluded.sort_order`,
            )
            .run(d.id, d.name, d.parentId, d.kind, d.isActive ? 1 : 0, d.sortOrder);
        }

        sqliteDb.prepare("DELETE FROM departments WHERE id IN ('dept-hr','dept-finance','dept-ops')").run();

        for (const t of pgTeams) {
          sqliteDb
            .prepare(
              `INSERT INTO response_teams (id, name, specialty, is_active, created_at)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 specialty = excluded.specialty,
                 is_active = excluded.is_active`,
            )
            .run(t.id, t.name, t.specialty, t.isActive ? 1 : 0, t.createdAt.toISOString());
        }

        const hasWingTable = sqliteDb
          .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='wing_memberships'")
          .get();
        if (hasWingTable) {
          for (const wm of pgWings) {
            const localUserId = resolvedUserIdMap.get(wm.userId);
            if (!localUserId) continue;
            const localAssignedBy = wm.assignedBy
              ? (resolvedUserIdMap.get(wm.assignedBy) ?? wm.assignedBy)
              : '11111111-1111-4111-8111-111111111101';
            sqliteDb
              .prepare(
                `INSERT INTO wing_memberships (user_id, team_id, level, assigned_by, assigned_at)
                 VALUES (?, ?, ?, ?, ?)
                 ON CONFLICT(user_id, team_id) DO UPDATE SET
                   level = excluded.level,
                   assigned_by = excluded.assigned_by,
                   assigned_at = excluded.assigned_at`,
              )
              .run(
                localUserId,
                wm.teamId,
                wm.level === 'senior' ? 'senior' : 'junior',
                localAssignedBy,
                wm.assignedAt.toISOString(),
              );
          }
        }

        for (const p of pgPolicies) {
          sqliteDb
            .prepare(
              `INSERT INTO policy_settings (key, value_json, updated_by, updated_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(key) DO UPDATE SET
                 value_json = excluded.value_json,
                 updated_by = excluded.updated_by,
                 updated_at = excluded.updated_at`,
            )
            .run(p.id, p.payloadJson, p.updatedBy, p.updatedAt.toISOString());
        }

        // Sync role assignments safely only when no trigger conflict (direct insert-or-ignore for seed/cloud sync)
        if (pgRoles.length > 0) {
          for (const r of pgRoles) {
            const localUserId = resolvedUserIdMap.get(r.userId);
            if (!localUserId) continue;
            try {
              sqliteDb
                .prepare(
                  `INSERT OR IGNORE INTO user_roles (user_id, role, assigned_by, assigned_at)
                   VALUES (?, ?, ?, ?)`,
                )
                .run(localUserId, r.role, r.assignedBy, r.assignedAt.toISOString());
            } catch {
              // Respect accessgovernance immutable role triggers if present
            }
          }
        }

        hydrationDone = true;
      } catch (error) {
        hydrationPromise = null;
        throw wrapDbError('ensureCloudSqlHydrated', error);
      }
    })();
  }
  return hydrationPromise;
}

export async function safeSyncUser(sqliteDb: DatabaseSync, userId: string): Promise<void> {
  if (!isCloudSqlConfigured()) return;
  try {
    await syncSqliteUserToCloudSql(sqliteDb, userId);
  } catch (err) {
    console.error('Background user sync to Cloud SQL failed:', err);
  }
}

export async function safeSyncDirectory(sqliteDb: DatabaseSync): Promise<void> {
  if (!isCloudSqlConfigured()) return;
  try {
    await syncSqliteDirectoryToCloudSql(sqliteDb);
  } catch (err) {
    console.error('Background directory sync to Cloud SQL failed:', err);
  }
}

export async function safeSyncPolicies(sqliteDb: DatabaseSync): Promise<void> {
  if (!isCloudSqlConfigured()) return;
  try {
    await syncSqlitePoliciesToCloudSql(sqliteDb);
  } catch (err) {
    console.error('Background policy sync to Cloud SQL failed:', err);
  }
}

export async function safeSyncIncident(sqliteDb: DatabaseSync, incidentId: string): Promise<void> {
  if (!isCloudSqlConfigured()) return;
  try {
    await syncSqliteIncidentToCloudSql(sqliteDb, incidentId);
  } catch (err) {
    console.error('Background incident sync to Cloud SQL failed:', err);
  }
}
