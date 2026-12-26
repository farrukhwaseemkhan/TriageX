import crypto from 'node:crypto';
import PDFDocument from 'pdfkit';
import {
  CATEGORY_LABELS,
  ROLE_LABELS,
  SEVERITY_LABELS,
  STATUS_LABELS,
  type IncidentDetail,
  type RoleName,
} from '../src/shared/types.ts';
import { formatPktDateTime } from '../src/shared/format.ts';

export interface ReceiptPolicyTargets {
  triageHighMin: number;
  triageOtherMin: number;
  escalationCriticalMin: number;
  escalationHighMin: number;
}

/**
 * Generates an official, real PDF Acknowledgement Receipt from persisted
 * database values only (Fix 11). Never invents missing facts; renders
 * "Not provided" whenever a field is empty and masks confidential reporters.
 */
export class AcknowledgementReceiptPdfBuilder {
  private clean(value: string | null | undefined, fallback = 'Not provided'): string {
    if (!value) return fallback;
    const stripped = String(value).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();
    return stripped.length > 0 ? stripped : fallback;
  }

  public async build(params: {
    incident: IncidentDetail;
    hideReporterIdentity: boolean;
    reporterRoleLabels: RoleName[];
    targets: ReceiptPolicyTargets;
  }): Promise<{ buffer: Buffer; sha256: string }> {
    const { incident, hideReporterIdentity, reporterRoleLabels, targets } = params;

    const buffer = await new Promise<Buffer>((resolve, reject) => {
      const doc = new PDFDocument({
        size: 'A4',
        margins: { top: 48, bottom: 54, left: 48, right: 48 },
        bufferPages: true,
        info: {
          Title: `Incident Report Receipt - ${incident.displayId}`,
          Author: 'TriageX',
          Subject: `Acknowledgement Receipt for ${incident.displayId}`,
        },
      });

      const chunks: Buffer[] = [];
      doc.on('data', (chunk: Buffer) => chunks.push(chunk));
      doc.on('end', () => resolve(Buffer.concat(chunks)));
      doc.on('error', reject);

      const pageWidth = doc.page.width - doc.page.margins.left - doc.page.margins.right;
      const leftX = doc.page.margins.left;

      const row = (label: string, val: string, mono = false) => {
        const y = doc.y;
        doc.font('Helvetica-Bold').fontSize(9.5).fillColor('#475569').text(label, leftX, y, { width: 165 });
        doc
          .font(mono ? 'Courier' : 'Helvetica')
          .fontSize(9.5)
          .fillColor('#0f172a')
          .text(this.clean(val), leftX + 170, y, { width: pageWidth - 170 });
        doc.moveDown(0.35);
      };

      // Top banner
      doc.rect(leftX, doc.y, pageWidth, 64).fill('#0f172a');
      const bandTop = doc.y + 12;
      doc.font('Helvetica-Bold').fontSize(8.5).fillColor('#93c5fd').text('AEGISDESK CIMS  ·  REPORT ACKNOWLEDGEMENT RECEIPT', leftX + 14, bandTop);
      doc.font('Helvetica-Bold').fontSize(16).fillColor('#ffffff').text(incident.displayId, leftX + 14, bandTop + 15);
      doc.y += 78;

      doc
        .font('Helvetica')
        .fontSize(9.5)
        .fillColor('#334155')
        .text('Keep this receipt for your records. Quote the complaint reference number above when asking about progress.', leftX, doc.y, {
          width: pageWidth,
        });
      doc.moveDown(0.8);

      // Summary fields strictly from persisted database row
      row('Complaint Reference', incident.displayId, true);
      row('Submitted (Asia/Karachi)', formatPktDateTime(incident.createdAt));
      row('Current Status', STATUS_LABELS[incident.status] ?? incident.status);
      row('Category (suggested)', CATEGORY_LABELS[incident.category] ?? incident.category);
      row(
        'Severity (suggested)',
        incident.severity
          ? `${SEVERITY_LABELS[incident.severity]} (confirmed by team)`
          : incident.suggestedSeverity
            ? `${SEVERITY_LABELS[incident.suggestedSeverity]} (suggested)`
            : 'Not provided'
      );
      row(
        'Reporter',
        hideReporterIdentity
          ? 'Confidential'
          : `${this.clean(incident.reporterName)} (${reporterRoleLabels.map((r) => ROLE_LABELS[r]).join(', ') || 'Reporter'})`
      );
      row('Affected Asset / System', incident.affectedAsset);
      row('Discovery Time', incident.discoveryTime ? formatPktDateTime(incident.discoveryTime) : 'Not provided');
      row('Attack Vector (as reported)', incident.sourceType ? String(incident.sourceType).replace(/_/g, ' ') : 'Not provided');

      doc.moveDown(0.6);
      doc.font('Helvetica-Bold').fontSize(11).fillColor('#0f172a').text('Description Provided', leftX, doc.y);
      doc.moveDown(0.2);
      doc.moveTo(leftX, doc.y).lineTo(leftX + pageWidth, doc.y).strokeColor('#cbd5e1').lineWidth(0.75).stroke();
      doc.moveDown(0.4);
      doc.font('Helvetica').fontSize(9.5).fillColor('#0f172a').text(this.clean(incident.description), leftX, doc.y, { width: pageWidth });
      doc.moveDown(0.8);

      // Evidence hashes (filenames + SHA-256 only; no raw file contents)
      doc.font('Helvetica-Bold').fontSize(11).fillColor('#0f172a').text('Attached Evidence Records', leftX, doc.y);
      doc.moveDown(0.2);
      doc.moveTo(leftX, doc.y).lineTo(leftX + pageWidth, doc.y).strokeColor('#cbd5e1').lineWidth(0.75).stroke();
      doc.moveDown(0.4);
      const evidenceList = incident.evidence ?? [];
      if (evidenceList.length === 0) {
        doc.font('Helvetica').fontSize(9.5).fillColor('#64748b').text('Not provided', leftX, doc.y);
      } else {
        for (const ev of evidenceList) {
          doc.font('Helvetica-Bold').fontSize(9).fillColor('#0f172a').text(this.clean(ev.originalName), leftX, doc.y);
          doc.font('Courier').fontSize(7.5).fillColor('#475569').text(`SHA-256: ${this.clean(ev.sha256)}`, leftX, doc.y);
          doc.moveDown(0.25);
        }
      }
      doc.moveDown(0.6);

      // Policy response targets
      doc.font('Helvetica-Bold').fontSize(11).fillColor('#0f172a').text('Next Steps & Response Targets', leftX, doc.y);
      doc.moveDown(0.2);
      doc.moveTo(leftX, doc.y).lineTo(leftX + pageWidth, doc.y).strokeColor('#cbd5e1').lineWidth(0.75).stroke();
      doc.moveDown(0.4);
      row('High / Critical Triage Target', `Within ${targets.triageHighMin} minutes`);
      row('Standard Triage Target', `Within ${targets.triageOtherMin} minutes`);
      row('Escalation Window (Critical / High)', `${targets.escalationCriticalMin} min / ${targets.escalationHighMin} min`);
      doc.moveDown(0.3);
      doc
        .font('Helvetica')
        .fontSize(9)
        .fillColor('#475569')
        .text('Sign in to TriageX and open your Reports list to check live status updates. No internal investigation notes appear on this receipt.', leftX, doc.y, {
          width: pageWidth,
        });

      doc.end();
    });

    const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
    return { buffer, sha256 };
  }
}

export const defaultReceiptPdfBuilder = new AcknowledgementReceiptPdfBuilder();
