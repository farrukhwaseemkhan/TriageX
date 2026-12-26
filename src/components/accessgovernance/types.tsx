import React from 'react';
import { Printer, X, ShieldCheck } from 'lucide-react';
import { ROLE_LABELS, type RoleName } from '../../shared/types.ts';

export type RequestableRole =
  | 'external_reporter'
  | 'incident_response'
  | 'security_analyst'
  | 'it_admin'
  | 'executive'
  | 'auditor';

export type TeamLevel = 'junior' | 'senior';

export interface GovTeam {
  id: string;
  name: string;
  specialty: string;
  isActive: number;
}

export interface SeverityPolicyRow {
  level: TeamLevel;
  allowedSeverities: string[];
}

export interface CoolingOffRow {
  role: string;
  untilAt: string;
  chainId: string;
}

export interface GovernanceMeta {
  teams: GovTeam[];
  severityLevelPolicy: SeverityPolicyRow[];
  coolingOff: CoolingOffRow[];
  policies: {
    coolingOffDays: number;
    approvalValidityDays: number;
    reminderBusinessDays: number;
    escalateDays: number;
    expireDays: number;
    emergencySuspendEnabled: boolean;
    signedApprovalDocEnabled: boolean;
    dualControlEnforced: boolean;
  };
}

export interface GovAttachment {
  id: string;
  purpose: string;
  originalName: string;
  sizeBytes: number;
  sha256: string;
  uploadedAt: string;
}

export interface GovDecision {
  id: string;
  requestId: string;
  deciderId: string;
  deciderName?: string;
  decision: string;
  reason: string;
  approvedRole: RoleName | null;
  approvedTeamId: string | null;
  approvedLevel: TeamLevel | null;
  alternativeRole: RoleName | null;
  decidedAt: string;
  stepUpVerifiedAt: string;
  contentHash: string;
  approvalDocAttachmentId: string | null;
  expiresAt: string;
  consumed?: boolean;
}

export interface GovRoleRequest {
  id: string;
  requesterId: string;
  requesterName?: string;
  requesterEmail?: string;
  requesterEmailVerified?: boolean;
  requesterIsActive?: boolean;
  requesterCreatedAt?: string;
  requesterRoles?: RoleName[];
  requestedRole: RequestableRole;
  requestedTeamId: string | null;
  requestedTeamName?: string | null;
  requestedLevel: TeamLevel | null;
  justification: string;
  supervisor: string;
  department: string;
  chainId: string;
  attemptNumber: number;
  status: string;
  previousRejectionResponse: string | null;
  riskFlags: string[];
  coolingOffUntil: string | null;
  remindedAt: string | null;
  escalatedAt: string | null;
  expiresAt: string | null;
  createdAt: string;
  updatedAt: string;
  decisions?: GovDecision[];
  attachments?: GovAttachment[];
  earlierChainAttempts?: Array<{
    id: string;
    attemptNumber: number;
    status: string;
    decisions: GovDecision[];
  }>;
}

export interface GovAdminActionApproval {
  id: string;
  requestId: string;
  deciderId: string;
  deciderName?: string;
  decision: string;
  reason: string;
  stepUpVerifiedAt: string;
  contentHash: string;
  expiresAt: string;
  decidedAt: string;
}

export interface GovAdminAction {
  id: string;
  requesterId: string;
  requesterName?: string;
  actionType: string;
  targetUserId: string | null;
  targetUserName?: string | null;
  targetKey: string | null;
  payload: Record<string, unknown>;
  payloadHash: string;
  reason: string;
  status: string;
  isEmergencyException: boolean;
  reviewDueAt: string | null;
  remindedAt: string | null;
  escalatedAt: string | null;
  expiresAt: string | null;
  createdAt: string;
  updatedAt: string;
  approvals?: GovAdminActionApproval[];
}

export interface PrintableDecisionPayload {
  disclaimer: string;
  request: GovRoleRequest;
  decisions: GovDecision[];
  grant: {
    id: string;
    role: RoleName;
    teamId: string | null;
    level: TeamLevel | null;
    executedByName?: string;
    executedAt: string;
    contentHash: string;
  } | null;
  attachments: GovAttachment[];
}

export const REQUESTABLE_ROLE_OPTIONS: Array<{
  role: RequestableRole;
  title: string;
  summary: string;
}> = [
  {
    role: 'external_reporter',
    title: 'External Reporter',
    summary: 'Verified external partner submitting and tracking security incidents.',
  },
  {
    role: 'incident_response',
    title: 'Incident Response Team',
    summary: 'Hands-on responder assigned to a specific team and seniority level.',
  },
  {
    role: 'security_analyst',
    title: 'Security Analyst',
    summary: 'Triage alerts, verify severity, and coordinate investigations.',
  },
  {
    role: 'it_admin',
    title: 'IT Administrator',
    summary: 'Manage operational connectors and infrastructure controls under dual control.',
  },
  {
    role: 'executive',
    title: 'Management / Executive',
    summary: 'Read-only strategic oversight and CISO escalation reviewer.',
  },
  {
    role: 'auditor',
    title: 'Auditor',
    summary: 'Read-only compliance review of incidents, ledger, and access records.',
  },
];

export const ADMIN_ACTION_LABELS: Record<string, string> = {
  create_account: 'Create Account (with 24h Invite)',
  issue_credentials: 'Issue / Reissue Activation Invite',
  set_account_enabled: 'Enable or Disable Account',
  change_role_team: 'Change / Revoke Role, Team or Level',
  verify_external_reporter: 'Verify External Reporter',
  change_policy: 'Change Policy Setting',
  toggle_connector: 'Switch Connector On / Off',
  rotate_connector_secret: 'Rotate Connector Secret',
  emergency_suspend: 'Emergency Account Suspension',
};

export const STATUS_DISPLAY: Record<string, { label: string; tone: string }> = {
  submitted: { label: 'Submitted', tone: 'text-sky-700 dark:text-sky-300 bg-sky-50 dark:bg-sky-950/50 border-sky-200 dark:border-sky-800' },
  with_ciso: { label: 'With the CISO', tone: 'text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-amber-950/50 border-amber-200 dark:border-amber-800' },
  approved: { label: 'Approved · Ready to execute', tone: 'text-emerald-700 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/50 border-emerald-200 dark:border-emerald-800' },
  executing: { label: 'Being set up', tone: 'text-indigo-700 dark:text-indigo-300 bg-indigo-50 dark:bg-indigo-950/50 border-indigo-200 dark:border-indigo-800' },
  completed: { label: 'Done', tone: 'text-emerald-700 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/50 border-emerald-200 dark:border-emerald-800' },
  rejected: { label: 'Rejected', tone: 'text-rose-700 dark:text-rose-300 bg-rose-50 dark:bg-rose-950/50 border-rose-200 dark:border-rose-800' },
  exhausted: { label: 'Exhausted · Cooling-off', tone: 'text-rose-800 dark:text-rose-200 bg-rose-100 dark:bg-rose-950/70 border-rose-300 dark:border-rose-800' },
  expired: { label: 'Expired', tone: 'text-slate-600 dark:text-slate-400 bg-slate-100 dark:bg-slate-900 border-slate-300 dark:border-slate-700' },
  cancelled: { label: 'Cancelled', tone: 'text-slate-600 dark:text-slate-400 bg-slate-100 dark:bg-slate-900 border-slate-300 dark:border-slate-700' },
  sent_back: { label: 'Sent back to CISO', tone: 'text-orange-700 dark:text-orange-300 bg-orange-50 dark:bg-orange-950/50 border-orange-200 dark:border-orange-800' },
  pending_ciso: { label: 'Pending CISO approval', tone: 'text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-amber-950/50 border-amber-200 dark:border-amber-800' },
  denied: { label: 'Denied', tone: 'text-rose-700 dark:text-rose-300 bg-rose-50 dark:bg-rose-950/50 border-rose-200 dark:border-rose-800' },
  executed: { label: 'Executed', tone: 'text-emerald-700 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/50 border-emerald-200 dark:border-emerald-800' },
  emergency_pending_review: { label: 'Emergency · Review due', tone: 'text-rose-700 dark:text-rose-300 bg-rose-50 dark:bg-rose-950/50 border-rose-300 dark:border-rose-800' },
  emergency_confirmed: { label: 'Emergency confirmed', tone: 'text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 border-slate-300 dark:border-slate-700' },
  emergency_restored: { label: 'Emergency restored', tone: 'text-emerald-700 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/50 border-emerald-200 dark:border-emerald-800' },
};

export function formatGovDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export function accountAgeDays(createdAt: string | undefined): string {
  if (!createdAt) return 'Unknown';
  const diff = Math.max(0, Date.now() - Date.parse(createdAt));
  const days = Math.floor(diff / 86400_000);
  if (days === 0) return 'Less than 1 day';
  return `${days} day${days === 1 ? '' : 's'}`;
}

export function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const res = String(reader.result ?? '');
      const comma = res.indexOf(',');
      resolve(comma >= 0 ? res.slice(comma + 1) : res);
    };
    reader.onerror = () => reject(new Error('Could not read selected file.'));
    reader.readAsDataURL(file);
  });
}

export function PrintableDecisionModal({
  record,
  onClose,
}: {
  record: PrintableDecisionPayload | null;
  onClose: () => void;
}) {
  if (!record) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 overflow-y-auto">
      <div className="w-full max-w-3xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-2xl shadow-2xl p-6 sm:p-8 space-y-6 my-8">
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4 print:border-black">
          <div>
            <div className="flex items-center gap-2 text-blue-700 dark:text-blue-400 text-xs font-semibold uppercase tracking-wider">
              <ShieldCheck className="w-4 h-4" />
              <span>TriageX Access Governance Decision Record</span>
            </div>
            <h2 className="text-xl font-semibold mt-1 text-slate-900 dark:text-slate-100">
              Request {record.request.id.slice(0, 8)}… · Attempt {record.request.attemptNumber} of 3
            </h2>
          </div>
          <div className="flex items-center gap-2 print:hidden">
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Printer className="w-3.5 h-3.5" /> Print
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close printable decision"
              className="p-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="rounded-lg border border-amber-300 dark:border-amber-700 bg-amber-50 dark:bg-amber-950/40 px-4 py-3 text-xs text-amber-900 dark:text-amber-200">
          <strong>Evidence notice:</strong> {record.disclaimer}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 space-y-1">
            <p className="text-slate-500">Requester</p>
            <p className="font-medium text-slate-900 dark:text-slate-100">{record.request.requesterName ?? record.request.requesterId}</p>
            <p className="text-slate-500">{record.request.department} · Supervisor: {record.request.supervisor}</p>
          </div>
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 space-y-1">
            <p className="text-slate-500">Requested Access</p>
            <p className="font-medium text-slate-900 dark:text-slate-100">
              {ROLE_LABELS[record.request.requestedRole] ?? record.request.requestedRole}
              {record.request.requestedLevel ? ` · ${record.request.requestedLevel}` : ''}
            </p>
            <p className="text-slate-500">Status: {STATUS_DISPLAY[record.request.status]?.label ?? record.request.status}</p>
          </div>
        </div>

        <div className="text-xs space-y-1.5">
          <p className="font-semibold text-slate-700 dark:text-slate-300">Justification</p>
          <p className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 whitespace-pre-wrap text-slate-700 dark:text-slate-300">
            {record.request.justification}
          </p>
        </div>

        <div className="space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">Recorded Decisions (Append-Only)</h3>
          {record.decisions.length === 0 ? (
            <p className="text-xs text-slate-500">No decisions recorded yet.</p>
          ) : (
            record.decisions.map((d) => (
              <div key={d.id} className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 text-xs space-y-1.5">
                <div className="flex flex-wrap justify-between gap-2">
                  <span className="font-semibold capitalize text-slate-900 dark:text-slate-100">
                    {d.decision.replace(/_/g, ' ')} — {d.deciderName ?? d.deciderId}
                  </span>
                  <span className="text-slate-500 tabular-nums">{formatGovDate(d.decidedAt)}</span>
                </div>
                <p className="text-slate-700 dark:text-slate-300">{d.reason}</p>
                {d.approvedRole && (
                  <p className="text-emerald-700 dark:text-emerald-400">
                    Approved grant: {ROLE_LABELS[d.approvedRole]}
                    {d.approvedLevel ? ` (${d.approvedLevel})` : ''} · Valid until {formatGovDate(d.expiresAt)}
                  </p>
                )}
                <p className="font-mono text-[10px] text-slate-500 break-all">
                  <span title="Step-up verification">Confirmed it&apos;s you</span>: {formatGovDate(d.stepUpVerifiedAt)} ·{' '}
                  <span title="SHA-256">File Fingerprint</span>: {d.contentHash}
                </p>
              </div>
            ))
          )}
        </div>

        {record.grant && (
          <div className="p-3.5 rounded-lg border border-emerald-200 dark:border-emerald-800 bg-emerald-50/60 dark:bg-emerald-950/30 text-xs space-y-1">
            <p className="font-semibold text-emerald-800 dark:text-emerald-300">Executed Role Grant (Single-Use Consumed)</p>
            <p className="text-emerald-900 dark:text-emerald-200">
              {ROLE_LABELS[record.grant.role]}
              {record.grant.level ? ` · ${record.grant.level}` : ''} executed by {record.grant.executedByName ?? 'System Administrator'} on {formatGovDate(record.grant.executedAt)}
            </p>
            <p className="font-mono text-[10px] text-emerald-700 dark:text-emerald-400 break-all">Hash: {record.grant.contentHash}</p>
          </div>
        )}
      </div>
    </div>
  );
}
