import crypto from 'node:crypto';
import PDFDocument from 'pdfkit';
import type { RoleName } from '../../src/shared/types.ts';
import { DomainRuleError, type User } from './users.ts';

export type ApprovalStatus = 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXECUTED' | 'EXPIRED';

/**
 * Abstract base class for dual-control governance requests (Architecture Spec §8.4).
 * Enforces SHA-256 content hash binding, 7-day expiry, single use, and three distinct people.
 */
export abstract class ApprovalRequest {
  public readonly requestId: string;
  public readonly requesterId: string;
  protected approverId: string | null = null;
  protected executorId: string | null = null;
  protected status: ApprovalStatus = 'PENDING';
  protected decisionReason: string | null = null;
  public readonly contentHash: string;
  public readonly expiresAt: Date;
  private readonly rawContent: string;

  protected constructor(requesterId: string, contentPayload: Record<string, unknown>, now = new Date(), requestId = crypto.randomUUID()) {
    this.requestId = requestId;
    this.requesterId = requesterId;
    this.rawContent = JSON.stringify(contentPayload);
    this.contentHash = ApprovalRequest.hashContent(this.rawContent);
    this.expiresAt = new Date(now.getTime() + 7 * 24 * 60 * 60_000);
  }

  public static hashContent(canonicalJson: string): string {
    return crypto.createHash('sha256').update(canonicalJson).digest('hex');
  }

  public getStatus(): ApprovalStatus {
    return this.status;
  }

  public getApproverId(): string | null {
    return this.approverId;
  }

  public getExecutorId(): string | null {
    return this.executorId;
  }

  public getDecisionReason(): string | null {
    return this.decisionReason;
  }

  public approve(by: User, reason: string, now = new Date()): void {
    this.assertNotExpired(now);
    if (this.status !== 'PENDING') {
      throw new DomainRuleError('INVALID_REQUEST_STATE', 'This request is no longer pending approval.', 409);
    }
    if (by.getId() === this.requesterId) {
      throw new DomainRuleError('SELF_APPROVAL_FORBIDDEN', 'You cannot approve your own request.', 403);
    }
    if (reason.trim().length < 5) {
      throw new DomainRuleError('REASON_REQUIRED', 'A decision reason is required.');
    }
    this.approverId = by.getId();
    this.decisionReason = reason.trim();
    this.status = 'APPROVED';
  }

  public reject(by: User, reason: string, now = new Date()): void {
    this.assertNotExpired(now);
    if (this.status !== 'PENDING') {
      throw new DomainRuleError('INVALID_REQUEST_STATE', 'This request is no longer pending approval.', 409);
    }
    if (by.getId() === this.requesterId) {
      throw new DomainRuleError('SELF_APPROVAL_FORBIDDEN', 'You cannot decide your own request.', 403);
    }
    if (reason.trim().length < 20) {
      throw new DomainRuleError('REASON_REQUIRED', 'Rejecting a request requires a reason of at least 20 characters.');
    }
    this.approverId = by.getId();
    this.decisionReason = reason.trim();
    this.status = 'REJECTED';
  }

  public execute(by: User, currentPayload: Record<string, unknown>, now = new Date()): { applied: string } {
    this.assertNotExpired(now);
    if (this.status !== 'APPROVED') {
      throw new DomainRuleError('NOT_APPROVED', 'Only an approved, unused request can be executed.', 409);
    }
    this.assertUnchanged(currentPayload);
    if (by.getId() === this.requesterId || by.getId() === this.approverId) {
      throw new DomainRuleError('SOD_VIOLATION', 'The requester, approver, and executor must be three different people.', 403);
    }
    this.executorId = by.getId();
    this.status = 'EXECUTED';
    return this.apply();
  }

  private assertNotExpired(now: Date): void {
    if (now.getTime() > this.expiresAt.getTime()) {
      this.status = 'EXPIRED';
      throw new DomainRuleError('APPROVAL_EXPIRED', 'This approval has expired.', 409);
    }
  }

  private assertUnchanged(currentPayload: Record<string, unknown>): void {
    const currentHash = ApprovalRequest.hashContent(JSON.stringify(currentPayload));
    if (currentHash !== this.contentHash) {
      throw new DomainRuleError('CONTENT_CHANGED', 'The request was edited after approval and cannot be executed.', 409);
    }
  }

  protected abstract apply(): { applied: string };
}

export class RoleRequest extends ApprovalRequest {
  public readonly requestedRole: RoleName;
  public readonly justification: string;

  constructor(requesterId: string, requestedRole: RoleName, justification: string, now?: Date) {
    if (requestedRole === 'system_admin' || requestedRole === 'security_manager') {
      throw new DomainRuleError('RESTRICTED_ROLE_REQUEST', 'High-privilege roles cannot be self-requested.', 403);
    }
    if (justification.trim().length < 50) {
      throw new DomainRuleError('JUSTIFICATION_TOO_SHORT', 'Please provide at least 50 characters explaining why this role is needed.');
    }
    super(requesterId, { type: 'role', requestedRole, justification: justification.trim() }, now);
    this.requestedRole = requestedRole;
    this.justification = justification.trim();
  }

  protected apply(): { applied: string } {
    return { applied: `role_grant:${this.requestedRole}` };
  }
}

export class AccountChangeRequest extends ApprovalRequest {
  public readonly targetUserId: string;
  public readonly changeType: 'CREATE' | 'ENABLE' | 'DISABLE' | 'RESET_PASSWORD' | 'CHANGE_ROLE';

  constructor(requesterId: string, targetUserId: string, changeType: AccountChangeRequest['changeType'], now?: Date) {
    super(requesterId, { type: 'account_change', targetUserId, changeType }, now);
    this.targetUserId = targetUserId;
    this.changeType = changeType;
  }

  protected apply(): { applied: string } {
    return { applied: `account_change:${this.changeType}:${this.targetUserId}` };
  }
}

export class PolicyChangeRequest extends ApprovalRequest {
  public readonly key: string;
  public readonly oldValue: unknown;
  public readonly newValue: unknown;

  constructor(requesterId: string, key: string, oldValue: unknown, newValue: unknown, now?: Date) {
    super(requesterId, { type: 'policy_change', key, oldValue, newValue }, now);
    this.key = key;
    this.oldValue = oldValue;
    this.newValue = newValue;
  }

  protected apply(): { applied: string } {
    return { applied: `policy_change:${this.key}` };
  }
}

export class ExportRequest extends ApprovalRequest {
  public readonly filterSummary: string;
  public readonly sharingLevel: 'internal_restricted' | 'regulator_only' | 'external_partner';

  constructor(requesterId: string, filterSummary: string, sharingLevel: ExportRequest['sharingLevel'], now?: Date) {
    super(requesterId, { type: 'export', filterSummary, sharingLevel }, now);
    this.filterSummary = filterSummary;
    this.sharingLevel = sharingLevel;
  }

  protected apply(): { applied: string } {
    return { applied: `export:${this.sharingLevel}` };
  }
}

/**
 * Single immutable entry in the SHA-256 hash-chained audit ledger.
 */
export class AuditEntry {
  public readonly seq: number;
  public readonly actorId: string | null;
  public readonly action: string;
  public readonly target: string;
  public readonly outcome: 'success' | 'denied' | 'failed';
  public readonly reason: string;
  public readonly at: string;
  public readonly prevHash: string;
  public readonly hash: string;

  constructor(
    data: {
      seq: number;
      actorId: string | null;
      action: string;
      target: string;
      outcome: 'success' | 'denied' | 'failed';
      reason: string;
      at?: string;
    },
    prevHash: string
  ) {
    this.seq = data.seq;
    this.actorId = data.actorId;
    this.action = data.action;
    this.target = data.target;
    this.outcome = data.outcome;
    this.reason = data.reason;
    this.at = data.at ?? new Date().toISOString();
    this.prevHash = prevHash;
    this.hash = AuditEntry.computeHash(this);
    Object.freeze(this);
  }

  public static computeHash(entry: {
    seq: number;
    actorId: string | null;
    action: string;
    target: string;
    outcome: string;
    reason: string;
    at: string;
    prevHash: string;
  }): string {
    const canonical = `${entry.seq}|${entry.actorId ?? ''}|${entry.action}|${entry.target}|${entry.outcome}|${entry.reason}|${entry.at}|${entry.prevHash}`;
    return crypto.createHash('sha256').update(canonical).digest('hex');
  }
}

/**
 * Append-only audit chain with tamper detection (T15). No update or delete methods exist.
 */
export class AuditLedger {
  private readonly entries: AuditEntry[] = [];

  public append(event: {
    actorId: string | null;
    action: string;
    target: string;
    outcome: 'success' | 'denied' | 'failed';
    reason: string;
    at?: string;
  }): AuditEntry {
    const prevHash = this.entries.length > 0 ? this.entries[this.entries.length - 1].hash : '0'.repeat(64);
    const entry = new AuditEntry({ ...event, seq: this.entries.length + 1 }, prevHash);
    this.entries.push(entry);
    return entry;
  }

  public getAll(): readonly AuditEntry[] {
    return Object.freeze([...this.entries]);
  }

  public verifyChain(): { ok: true; count: number } | { ok: false; brokenAtSeq: number } {
    let expectedPrev = '0'.repeat(64);
    for (const entry of this.entries) {
      if (entry.prevHash !== expectedPrev) {
        return { ok: false, brokenAtSeq: entry.seq };
      }
      const recomputed = AuditEntry.computeHash(entry);
      if (entry.hash !== recomputed) {
        return { ok: false, brokenAtSeq: entry.seq };
      }
      expectedPrev = entry.hash;
    }
    return { ok: true, count: this.entries.length };
  }
}

export type DocumentCategory = 'evidence' | 'approval_form' | 'policy' | 'receipt' | 'export';

const CATEGORY_ALLOWED_EXTENSIONS: Record<DocumentCategory, ReadonlySet<string>> = {
  evidence: new Set(['pdf', 'png', 'jpg', 'jpeg', 'webp', 'txt', 'log', 'csv', 'eml', 'docx', 'xlsx']),
  approval_form: new Set(['pdf']),
  policy: new Set(['pdf', 'docx', 'xlsx', 'pptx']),
  receipt: new Set(['pdf']),
  export: new Set(['pdf', 'csv']),
};

const BLOCKED_EXTENSIONS = new Set([
  'exe', 'dll', 'bat', 'cmd', 'sh', 'ps1', 'js', 'mjs', 'ts', 'php', 'py', 'rb', 'jar',
  'html', 'htm', 'svg', 'xml',
  'docm', 'xlsm', 'pptm', 'dotm',
  'zip', 'rar', '7z', 'tar', 'gz',
]);

export class DocumentVersion {
  public readonly versionNumber: number;
  public readonly storagePath: string;
  public readonly mime: string;
  public readonly sizeBytes: number;
  public readonly sha256: string;
  public readonly uploadedBy: string;
  public readonly at: Date;

  constructor(data: {
    versionNumber: number;
    storagePath: string;
    mime: string;
    sizeBytes: number;
    sha256: string;
    uploadedBy: string;
    at?: Date;
  }) {
    this.versionNumber = data.versionNumber;
    this.storagePath = data.storagePath;
    this.mime = data.mime;
    this.sizeBytes = data.sizeBytes;
    this.sha256 = data.sha256;
    this.uploadedBy = data.uploadedBy;
    this.at = data.at ?? new Date();
    Object.freeze(this);
  }
}

export class Document {
  public readonly id: string;
  public readonly category: DocumentCategory;
  public readonly displayName: string;
  public readonly ownerId: string;
  private readonly versions: DocumentVersion[] = [];
  private legalHold: boolean;

  constructor(meta: { id: string; category: DocumentCategory; displayName: string; ownerId: string; legalHold?: boolean }) {
    this.id = meta.id;
    this.category = meta.category;
    this.displayName = meta.displayName;
    this.ownerId = meta.ownerId;
    this.legalHold = Boolean(meta.legalHold);
  }

  public isUnderLegalHold(): boolean {
    return this.legalHold;
  }

  public setLegalHold(hold: boolean): void {
    this.legalHold = hold;
  }

  public addVersion(version: DocumentVersion): void {
    // Versions are append-only and never overwrite an earlier version.
    this.versions.push(version);
  }

  public latest(): DocumentVersion | null {
    return this.versions.length > 0 ? this.versions[this.versions.length - 1] : null;
  }

  public getVersions(): readonly DocumentVersion[] {
    return Object.freeze([...this.versions]);
  }

  public canRemove(): boolean {
    return !this.legalHold;
  }

  public canBeReadBy(actor: User): boolean {
    if (actor.getId() === this.ownerId) return true;
    if (this.category === 'approval_form') {
      return ['system_admin', 'security_manager', 'auditor'].includes(actor.getRole());
    }
    if (this.category === 'evidence') {
      return ['security_analyst', 'security_manager', 'auditor'].includes(actor.getRole());
    }
    if (this.category === 'receipt') {
      return actor.getId() === this.ownerId;
    }
    return ['security_manager', 'auditor', 'system_admin'].includes(actor.getRole());
  }
}

export interface MalwareScanner {
  getStatus(): { configured: boolean; label: string };
  scan(bytes: Buffer, fileName: string): { clean: boolean; scanned: boolean; message: string };
}

/**
 * Honest adapter used when no external antivirus scanner binary is configured.
 */
export class UnavailableMalwareScanner implements MalwareScanner {
  public getStatus(): { configured: boolean; label: string } {
    return {
      configured: false,
      label: 'No external malware scanner configured in this environment. File type, size, and signature checks are active.',
    };
  }

  public scan(): { clean: boolean; scanned: boolean; message: string } {
    return {
      clean: true,
      scanned: false,
      message: 'External malware scan unavailable; policy allow-list and magic-byte verification passed.',
    };
  }
}

/**
 * Validates and registers safe documents across categories (Architecture Spec §7 & §8.4, T14).
 */
export class DocumentService {
  private readonly scanner: MalwareScanner;
  private readonly maxBytes: number;

  constructor(scanner: MalwareScanner = new UnavailableMalwareScanner(), maxBytes = 10 * 1024 * 1024) {
    this.scanner = scanner;
    this.maxBytes = maxBytes;
  }

  public getScannerStatus() {
    return this.scanner.getStatus();
  }

  public inspectUpload(category: DocumentCategory, originalName: string, buffer: Buffer): {
    ok: true;
    ext: string;
    sha256: string;
    scanNote: string;
  } | {
    ok: false;
    reason: string;
  } {
    if (!originalName || originalName.includes('\0') || originalName.includes('..') || /[/\\]/.test(originalName)) {
      return { ok: false, reason: 'Invalid file name.' };
    }
    const parts = originalName.trim().toLowerCase().split('.');
    if (parts.length < 2) {
      return { ok: false, reason: 'File must include a supported extension.' };
    }
    const ext = parts[parts.length - 1] ?? '';
    const innerExts = parts.slice(1, -1);

    if (BLOCKED_EXTENSIONS.has(ext) || innerExts.some((e) => BLOCKED_EXTENSIONS.has(e))) {
      return { ok: false, reason: 'This file type is not allowed.' };
    }
    const allowed = CATEGORY_ALLOWED_EXTENSIONS[category];
    if (!allowed || !allowed.has(ext)) {
      return { ok: false, reason: `File type .${ext} is not allowed for this document category.` };
    }
    if (buffer.length === 0) {
      return { ok: false, reason: 'Empty files cannot be uploaded.' };
    }
    if (buffer.length > this.maxBytes) {
      return { ok: false, reason: `File exceeds the ${Math.round(this.maxBytes / (1024 * 1024))} MB limit.` };
    }

    const head = buffer.subarray(0, 256).toString('latin1').toLowerCase();
    if (head.includes('<svg') || head.includes('<script') || head.includes('<html') || head.includes('<?php') || head.startsWith('mz')) {
      return { ok: false, reason: 'File contents did not pass safety checks.' };
    }

    if (ext === 'pdf' && buffer.subarray(0, 5).toString('ascii') !== '%PDF-') {
      return { ok: false, reason: 'File contents do not match a valid PDF document.' };
    }
    if (ext === 'png' && buffer.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a') {
      return { ok: false, reason: 'File contents do not match a valid PNG image.' };
    }
    if ((ext === 'jpg' || ext === 'jpeg') && buffer.subarray(0, 3).toString('hex') !== 'ffd8ff') {
      return { ok: false, reason: 'File contents do not match a valid JPEG image.' };
    }

    const scan = this.scanner.scan(buffer, originalName);
    if (!scan.clean) {
      return { ok: false, reason: scan.message };
    }

    const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
    return { ok: true, ext, sha256, scanNote: scan.message };
  }
}

/**
 * Generates an official PDF CISO Approval Form record from persisted governance data.
 * Uploading a signed PDF never grants a role — only the CISO's authenticated decision does.
 */
export class ApprovalFormService {
  public async generate(record: {
    formNumber: string;
    requestType: string;
    requesterName: string;
    targetUserName: string;
    requestedChange: string;
    justification: string;
    status: string;
    approverName?: string | null;
    executorName?: string | null;
    decisionReason?: string | null;
    contentHash: string;
    createdAt: string;
  }): Promise<{ buffer: Buffer; sha256: string }> {
    const buffer = await new Promise<Buffer>((resolve, reject) => {
      const doc = new PDFDocument({
        size: 'A4',
        margins: { top: 48, bottom: 52, left: 48, right: 48 },
        info: {
          Title: `CISO Approval Form - ${record.formNumber}`,
          Author: 'TriageX',
        },
      });
      const chunks: Buffer[] = [];
      doc.on('data', (c: Buffer) => chunks.push(c));
      doc.on('end', () => resolve(Buffer.concat(chunks)));
      doc.on('error', reject);

      const width = doc.page.width - doc.page.margins.left - doc.page.margins.right;
      const x = doc.page.margins.left;

      const field = (label: string, value: string | null | undefined, mono = false) => {
        const y = doc.y;
        doc.font('Helvetica-Bold').fontSize(9.5).fillColor('#475569').text(label, x, y, { width: 165 });
        doc
          .font(mono ? 'Courier' : 'Helvetica')
          .fontSize(9.5)
          .fillColor('#0f172a')
          .text((value && String(value).trim()) || 'Not provided', x + 170, y, { width: width - 170 });
        doc.moveDown(0.35);
      };

      doc.rect(x, doc.y, width, 60).fill('#0f172a');
      doc.font('Helvetica-Bold').fontSize(8.5).fillColor('#93c5fd').text('AEGISDESK CIMS  ·  ACCESS & CHANGE APPROVAL RECORD', x + 14, doc.y + 12);
      doc.font('Helvetica-Bold').fontSize(15).fillColor('#ffffff').text(record.formNumber, x + 14, doc.y + 15);
      doc.y += 40;

      doc.moveDown(0.5);
      field('Request Type', record.requestType);
      field('Status', record.status);
      field('Created At', record.createdAt);
      field('Requested By', record.requesterName);
      field('Target Account', record.targetUserName);
      field('Requested Change', record.requestedChange);
      field('Justification', record.justification);
      field('Approved / Decided By', record.approverName ?? 'Pending CISO decision');
      field('Decision Reason', record.decisionReason ?? 'Not provided');
      field('Executed By', record.executorName ?? 'Pending execution');
      field('Content Hash (SHA-256)', record.contentHash, true);

      doc.moveDown(0.8);
      doc.rect(x, doc.y, width, 44).fill('#f8fafc').strokeColor('#cbd5e1').stroke();
      doc
        .font('Helvetica-Bold')
        .fontSize(8.5)
        .fillColor('#334155')
        .text(
          'Important: This PDF is a permanent record only. Uploading a signed copy never grants a role or executes a change. Only the CISO’s signed-in approval decision authorizes execution.',
          x + 12,
          doc.y + 10,
          { width: width - 24 }
        );

      doc.end();
    });

    const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
    return { buffer, sha256 };
  }
}
