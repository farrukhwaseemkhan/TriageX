import {
  boolean,
  integer,
  pgTable,
  primaryKey,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: text('id').primaryKey(),
  firebaseUid: text('firebase_uid').unique(),
  email: text('email').notNull().unique(),
  username: text('username').unique(),
  fullName: text('full_name').notNull(),
  department: text('department').notNull().default('Platform & IT Infrastructure'),
  jobTitle: text('job_title').notNull().default(''),
  passwordHash: text('password_hash'),
  mfaEnabled: boolean('mfa_enabled').notNull().default(false),
  mfaSecret: text('mfa_secret'),
  themePref: text('theme_pref').notNull().default('dark'),
  avatarUrl: text('avatar_url'),
  isActive: boolean('is_active').notNull().default(true),
  isEmailVerified: boolean('is_email_verified').notNull().default(false),
  isDemoAccount: boolean('is_demo_account').notNull().default(false),
  mustChangePassword: boolean('must_change_password').notNull().default(false),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const userRoles = pgTable(
  'user_roles',
  {
    userId: text('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    role: text('role').notNull(),
    assignedBy: text('assigned_by'),
    assignedAt: timestamp('assigned_at').defaultNow().notNull(),
  },
  (table) => [primaryKey({ columns: [table.userId, table.role] })],
);

export const departments = pgTable('departments', {
  id: text('id').primaryKey(),
  name: text('name').notNull().unique(),
  parentId: text('parent_id'),
  kind: text('kind').notNull(),
  isActive: boolean('is_active').notNull().default(true),
  sortOrder: integer('sort_order').notNull().default(50),
});

export const responseTeams = pgTable('response_teams', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  specialty: text('specialty').notNull().default(''),
  isActive: boolean('is_active').notNull().default(true),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const wingMemberships = pgTable(
  'wing_memberships',
  {
    userId: text('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    teamId: text('team_id')
      .notNull()
      .references(() => responseTeams.id, { onDelete: 'cascade' }),
    level: text('level').notNull().default('junior'),
    assignedBy: text('assigned_by'),
    assignedAt: timestamp('assigned_at').defaultNow().notNull(),
  },
  (table) => [primaryKey({ columns: [table.userId, table.teamId] })],
);

export const incidents = pgTable('incidents', {
  id: text('id').primaryKey(),
  referenceCode: text('reference_code').notNull().unique(),
  title: text('title').notNull(),
  description: text('description').notNull().default(''),
  category: text('category').notNull(),
  severity: text('severity').notNull(),
  status: text('status').notNull(),
  reporterId: text('reporter_id'),
  ownerId: text('owner_id'),
  ownerTeam: text('owner_team'),
  wingTeamId: text('wing_team_id'),
  affectedSystem: text('affected_system'),
  source: text('source').notNull().default('portal'),
  isSample: boolean('is_sample').notNull().default(false),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const securityPolicies = pgTable('security_policies', {
  id: text('id').primaryKey(),
  payloadJson: text('payload_json').notNull(),
  updatedBy: text('updated_by'),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const auditLogs = pgTable('audit_logs', {
  id: text('id').primaryKey(),
  actorId: text('actor_id'),
  action: text('action').notNull(),
  entityType: text('entity_type'),
  entityId: text('entity_id'),
  summary: text('summary').notNull().default(''),
  metadataJson: text('metadata_json'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const appStateSnapshots = pgTable('app_state_snapshots', {
  snapshotKey: text('snapshot_key').primaryKey(),
  payloadJson: text('payload_json').notNull(),
  checksumSha256: text('checksum_sha256').notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});
