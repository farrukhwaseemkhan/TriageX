import PDFDocument from 'pdfkit';
import {
  CATEGORY_LABELS,
  ROLE_LABELS,
  SEVERITY_LABELS,
  STATUS_LABELS,
  type IncidentDetail,
  type RoleName,
} from '../src/shared/types.ts';
import { formatBytes, formatPktDateTime } from '../src/shared/format.ts';

function cleanText(val: string | null | undefined, fallback = '—'): string {
  if (!val) return fallback;
  return String(val).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim() || fallback;
}

export async function generateIncidentPdfBuffer(params: {
  incident: IncidentDetail;
  safeReporterView: boolean;
  exportedByName: string;
  exportedByRoles: RoleName[];
}): Promise<Buffer> {
  const { incident, safeReporterView, exportedByName, exportedByRoles } = params;

  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({
      size: 'A4',
      margins: { top: 48, bottom: 54, left: 48, right: 48 },
      bufferPages: true,
      info: {
        Title: `TriageX Incident Report - ${incident.displayId}`,
        Author: 'TriageX · Signal in. Containment out.',
        Subject: incident.title,
      },
    });

    const chunks: Buffer[] = [];
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const pageWidth = doc.page.width - doc.page.margins.left - doc.page.margins.right;
    const leftX = doc.page.margins.left;
    const bottomLimit = doc.page.height - doc.page.margins.bottom - 20;

    const ensureSpace = (neededHeight: number) => {
      if (doc.y + neededHeight > bottomLimit) {
        doc.addPage();
      }
    };

    const drawSectionHeader = (title: string) => {
      ensureSpace(38);
      doc.moveDown(0.5);
      doc.font('Helvetica-Bold').fontSize(12).fillColor('#0f172a').text(title, leftX, doc.y);
      doc.moveDown(0.2);
      const y = doc.y;
      doc.moveTo(leftX, y).lineTo(leftX + pageWidth, y).strokeColor('#cbd5e1').lineWidth(0.75).stroke();
      doc.moveDown(0.45);
    };

    const drawKeyValueRow = (label: string, value: string, mono = false) => {
      ensureSpace(22);
      const startY = doc.y;
      doc.font('Helvetica-Bold').fontSize(9).fillColor('#475569').text(label, leftX, startY, { width: 145 });
      doc
        .font(mono ? 'Courier' : 'Helvetica')
        .fontSize(9.5)
        .fillColor('#0f172a')
        .text(cleanText(value), leftX + 150, startY, { width: pageWidth - 150 });
      doc.moveDown(0.25);
    };

    // Header Band
    doc.rect(leftX, doc.y, pageWidth, 68).fill('#0f172a');
    const bandTop = doc.y + 12;
    doc
      .font('Helvetica-Bold')
      .fontSize(9)
      .fillColor('#93c5fd')
      .text('AEGISDESK CIMS  ·  INDUSGRID OPERATIONS  ·  SYNTHETIC WORKSPACE', leftX + 14, bandTop);
    doc
      .font('Helvetica-Bold')
      .fontSize(16)
      .fillColor('#ffffff')
      .text(
        safeReporterView
          ? `Incident Report Summary — ${incident.displayId}`
          : `Comprehensive Incident Report — ${incident.displayId}`,
        leftX + 14,
        bandTop + 16
      );
    doc
      .font('Helvetica')
      .fontSize(8.5)
      .fillColor('#cbd5e1')
      .text(
        `Exported ${formatPktDateTime(new Date().toISOString())} by ${cleanText(exportedByName)} (${exportedByRoles.map((r) => ROLE_LABELS[r]).join(', ')})`,
        leftX + 14,
        bandTop + 39
      );

    doc.y = bandTop + 68;

    if (incident.isConfidential) {
      ensureSpace(28);
      doc.rect(leftX, doc.y, pageWidth, 22).fill('#fef3c7');
      doc
        .font('Helvetica-Bold')
        .fontSize(8.5)
        .fillColor('#92400e')
        .text(
          'CONFIDENTIAL INCIDENT RECORD · Reporter identity and restricted records are protected according to role permissions.',
          leftX + 10,
          doc.y + 6
        );
      doc.y += 28;
    }

    // 1. Executive Summary & Metadata
    drawSectionHeader('1. Incident Summary & Classification');
    drawKeyValueRow('Incident ID', incident.displayId, true);
    drawKeyValueRow('Title', incident.title);
    drawKeyValueRow('Current Status', STATUS_LABELS[incident.status]);
    drawKeyValueRow('Severity', incident.severity ? SEVERITY_LABELS[incident.severity] : 'Unassigned');
    drawKeyValueRow('Category', CATEGORY_LABELS[incident.category]);
    drawKeyValueRow('Affected Asset', incident.affectedAsset, true);
    drawKeyValueRow('Intake Source', incident.sourceType.toUpperCase());
    if (incident.externalRef && !safeReporterView) {
      drawKeyValueRow('External Reference', incident.externalRef, true);
    }
    drawKeyValueRow(
      'Reporter',
      incident.reporterEmail ? `${incident.reporterName} (${incident.reporterEmail})` : incident.reporterName
    );
    drawKeyValueRow(
      'Accountable Owner',
      incident.ownerName
        ? `${incident.ownerName}${incident.ownerTeam ? ` · ${incident.ownerTeam}` : ''}`
        : 'Unassigned'
    );
    drawKeyValueRow('Discovery Time', formatPktDateTime(incident.discoveryTime), true);
    drawKeyValueRow('Created At', formatPktDateTime(incident.createdAt), true);
    if (!safeReporterView) {
      drawKeyValueRow(
        'First Review Time Limit',
        `${formatPktDateTime(incident.triageDueAt)}${incident.triageOverdue ? ' (OVERDUE)' : ''}`,
        true
      );
      if (incident.triagedAt) {
        drawKeyValueRow('First Review Completed', formatPktDateTime(incident.triagedAt), true);
      }
      if (incident.closedAt) {
        drawKeyValueRow('Closed At', formatPktDateTime(incident.closedAt), true);
      }
      drawKeyValueRow('Regulated Data Flag', incident.involvesRegulatedData ? 'Yes' : 'No');
      drawKeyValueRow('Legal Impact Flag', incident.legalImpact ? 'Yes' : 'No');
      if (incident.duplicateOfDisplayId) {
        drawKeyValueRow('Duplicate Linked To', incident.duplicateOfDisplayId, true);
      }
      if (incident.rejectionReason) {
        drawKeyValueRow('Rejection Reason', incident.rejectionReason);
      }
    }

    ensureSpace(45);
    doc.moveDown(0.3);
    doc.font('Helvetica-Bold').fontSize(9.5).fillColor('#334155').text('Incident Description', leftX, doc.y);
    doc.moveDown(0.2);
    doc.font('Helvetica').fontSize(9.5).fillColor('#0f172a').text(cleanText(incident.description), leftX, doc.y, {
      width: pageWidth,
      lineGap: 2,
    });
    doc.moveDown(0.5);

    // 2. Lifecycle Timeline
    drawSectionHeader(safeReporterView ? '2. Status Updates' : '2. Lifecycle Status History');
    if (incident.statusHistory.length === 0) {
      doc.font('Helvetica').fontSize(9).fillColor('#64748b').text('No status transitions recorded.', leftX);
    } else {
      for (const h of incident.statusHistory) {
        ensureSpace(34);
        const transitionLabel = h.fromStatus
          ? `${STATUS_LABELS[h.fromStatus]} -> ${STATUS_LABELS[h.toStatus]}`
          : STATUS_LABELS[h.toStatus];
        doc
          .font('Helvetica-Bold')
          .fontSize(9)
          .fillColor('#0f172a')
          .text(`${transitionLabel}  ·  ${formatPktDateTime(h.at)}  ·  by ${cleanText(h.actorName)}`, leftX, doc.y, {
            width: pageWidth,
          });
        doc.font('Helvetica').fontSize(8.5).fillColor('#334155').text(cleanText(h.reason), leftX + 10, doc.y, {
          width: pageWidth - 10,
        });
        doc.moveDown(0.3);
      }
    }

    if (!safeReporterView && incident.assignments.length > 0) {
      drawSectionHeader('3. Assignment History');
      for (const a of incident.assignments) {
        ensureSpace(32);
        doc
          .font('Helvetica-Bold')
          .fontSize(9)
          .fillColor('#0f172a')
          .text(
            `Assigned to ${cleanText(a.assigneeName ?? a.assigneeTeam ?? 'Response Team')}  ·  ${formatPktDateTime(a.at)}  ·  by ${cleanText(a.assignedByName)}`,
            leftX,
            doc.y,
            { width: pageWidth }
          );
        doc.font('Helvetica').fontSize(8.5).fillColor('#334155').text(cleanText(a.reason), leftX + 10, doc.y, {
          width: pageWidth - 10,
        });
        doc.moveDown(0.3);
      }
    }

    // Investigation Notes & Actions & Recovery (hidden from safe reporter view)
    if (!safeReporterView) {
      drawSectionHeader('4. Investigation Notes (Append-Only)');
      if (incident.notes.length === 0) {
        doc.font('Helvetica').fontSize(9).fillColor('#64748b').text('No investigation notes recorded.', leftX);
      } else {
        for (const n of incident.notes) {
          ensureSpace(38);
          doc
            .font('Helvetica-Bold')
            .fontSize(9)
            .fillColor('#0f172a')
            .text(`[${n.kind.toUpperCase()}] ${cleanText(n.authorName)}  ·  ${formatPktDateTime(n.at)}`, leftX, doc.y, {
              width: pageWidth,
            });
          doc.font('Helvetica').fontSize(9).fillColor('#1e293b').text(cleanText(n.body), leftX + 10, doc.y, {
            width: pageWidth - 10,
          });
          doc.moveDown(0.35);
        }
      }

      drawSectionHeader('5. Response Actions & Recovery Verification');
      if (incident.actions.length === 0) {
        doc.font('Helvetica').fontSize(9).fillColor('#64748b').text('No response actions recorded.', leftX);
      } else {
        for (const a of incident.actions) {
          ensureSpace(40);
          const simLabel = a.simulated ? ' [SIMULATED]' : '';
          doc
            .font('Helvetica-Bold')
            .fontSize(9)
            .fillColor('#0f172a')
            .text(
              `${a.type.toUpperCase()}${a.affectsLiveSystem ? ' (Live System)' : ''}  ·  Status: ${a.approvalStatus.toUpperCase()}${simLabel}`,
              leftX,
              doc.y,
              { width: pageWidth }
            );
          doc
            .font('Helvetica')
            .fontSize(8.5)
            .fillColor('#334155')
            .text(
              `${cleanText(a.description)} (Requested by ${cleanText(a.requestedByName)}${
                a.approvedByName ? `, decided by ${cleanText(a.approvedByName)}` : ''
              })`,
              leftX + 10,
              doc.y,
              { width: pageWidth - 10 }
            );
          if (a.outcome) {
            doc.font('Helvetica-Oblique').fontSize(8.5).fillColor('#475569').text(`Outcome: ${cleanText(a.outcome)}`, leftX + 10, doc.y, {
              width: pageWidth - 10,
            });
          }
          doc.moveDown(0.3);
        }
      }

      if (incident.recoveryResults.length > 0) {
        doc.moveDown(0.2);
        doc.font('Helvetica-Bold').fontSize(9.5).fillColor('#334155').text('Recovery Verification Logs', leftX);
        doc.moveDown(0.2);
        for (const rr of incident.recoveryResults) {
          ensureSpace(26);
          doc
            .font('Helvetica')
            .fontSize(8.5)
            .fillColor('#0f172a')
            .text(
              `• ${cleanText(rr.systemName)} (${rr.source}): ${rr.status}  ·  by ${cleanText(rr.enteredByName)} at ${formatPktDateTime(rr.createdAt)}${
                rr.notes ? ` — ${cleanText(rr.notes)}` : ''
              }`,
              leftX + 6,
              doc.y,
              { width: pageWidth - 6 }
            );
          doc.moveDown(0.2);
        }
      }
    }

    // Evidence Vault
    drawSectionHeader(safeReporterView ? '3. My Uploaded Attachments' : '6. Evidence Files & Handling History');
    if (!safeReporterView && incident.evidenceAccessLevel === 'none') {
      doc.font('Helvetica').fontSize(9).fillColor('#64748b').text('You do not have access to this evidence. Ask the Case Lead.', leftX);
    } else if (incident.evidence.length === 0) {
      doc.font('Helvetica').fontSize(9).fillColor('#64748b').text('No evidence files attached.', leftX);
    } else {
      for (const ev of incident.evidence) {
        ensureSpace(34);
        doc
          .font('Helvetica-Bold')
          .fontSize(9)
          .fillColor('#0f172a')
          .text(
            `${cleanText(ev.originalName)} (${formatBytes(ev.sizeBytes)}, ${cleanText(ev.mime)})${ev.restricted ? ' [RESTRICTED]' : ''}`,
            leftX,
            doc.y,
            { width: pageWidth }
          );
        doc
          .font('Courier')
          .fontSize(8)
          .fillColor('#475569')
          .text(`File Fingerprint (SHA-256): ${ev.sha256}`, leftX + 10, doc.y, { width: pageWidth - 10 });
        doc
          .font('Helvetica')
          .fontSize(8)
          .fillColor('#64748b')
          .text(`Uploaded by ${cleanText(ev.uploaderName)} on ${formatPktDateTime(ev.uploadedAt)}`, leftX + 10, doc.y, {
            width: pageWidth - 10,
          });
        doc.moveDown(0.3);
      }
    }

    if (!safeReporterView && incident.evidenceAccessLogs.length > 0) {
      doc.moveDown(0.2);
      doc.font('Helvetica-Bold').fontSize(9.5).fillColor('#334155').text('Evidence Handling History', leftX);
      doc.moveDown(0.2);
      for (const log of incident.evidenceAccessLogs.slice(0, 20)) {
        ensureSpace(20);
        doc
          .font('Helvetica')
          .fontSize(8.5)
          .fillColor('#334155')
          .text(
            `• ${cleanText(log.originalName)} — ${log.action} by ${cleanText(log.userName)} (${log.hashVerified ? 'Fingerprint verified' : 'FINGERPRINT MISMATCH'}) · ${formatPktDateTime(log.at)}`,
            leftX + 6,
            doc.y,
            { width: pageWidth - 6 }
          );
      }
    }

    if (!safeReporterView) {
      // Threat Intelligence
      if (incident.threatLookups.length > 0) {
        drawSectionHeader('7. Known Threat Information (Simulated)');
        for (const t of incident.threatLookups) {
          ensureSpace(22);
          doc
            .font('Courier')
            .fontSize(8.5)
            .fillColor('#0f172a')
            .text(`${t.indicatorType.toUpperCase()}: ${cleanText(t.indicator)}`, leftX, doc.y, { width: pageWidth });
          doc
            .font('Helvetica')
            .fontSize(8.5)
            .fillColor('#334155')
            .text(
              `Reputation: ${t.reputation.toUpperCase()}  ·  Category: ${cleanText(t.category)}  ·  Source: ${cleanText(t.source)}  ·  ${formatPktDateTime(t.retrievedAt)}`,
              leftX + 10,
              doc.y,
              { width: pageWidth - 10 }
            );
          doc.moveDown(0.25);
        }
      }

      // Governance, Closure, Escalations, PIR, Legal, Sharing
      drawSectionHeader('8. Governance, Escalations, Closure & Regulatory Review');

      if (incident.escalations.length > 0) {
        for (const esc of incident.escalations) {
          ensureSpace(22);
          doc
            .font('Helvetica')
            .fontSize(8.5)
            .fillColor('#0f172a')
            .text(
              `Escalation (${esc.level.toUpperCase()}) due ${formatPktDateTime(esc.dueAt)} — ${
                esc.acknowledgedAt
                  ? `Acknowledged by ${cleanText(esc.acknowledgedByName)} at ${formatPktDateTime(esc.acknowledgedAt)}`
                  : 'Pending acknowledgement'
              }`,
              leftX,
              doc.y,
              { width: pageWidth }
            );
          doc.moveDown(0.2);
        }
      }

      if (incident.closures.length > 0) {
        for (const c of incident.closures) {
          ensureSpace(54);
          doc
            .font('Helvetica-Bold')
            .fontSize(9)
            .fillColor('#0f172a')
            .text(`Closure Record — by ${cleanText(c.closedByName)} on ${formatPktDateTime(c.closedAt)}`, leftX, doc.y);
          doc.font('Helvetica').fontSize(8.5).fillColor('#334155').text(`Summary: ${cleanText(c.summary)}`, leftX + 10, doc.y, {
            width: pageWidth - 10,
          });
          doc.font('Helvetica').fontSize(8.5).fillColor('#334155').text(`Root Cause: ${cleanText(c.rootCause)}`, leftX + 10, doc.y, {
            width: pageWidth - 10,
          });
          doc
            .font('Helvetica')
            .fontSize(8.5)
            .fillColor('#334155')
            .text(`Verification: ${cleanText(c.verificationResult)}`, leftX + 10, doc.y, { width: pageWidth - 10 });
          doc.moveDown(0.3);
        }
      } else {
        doc.font('Helvetica').fontSize(8.5).fillColor('#64748b').text('Incident has not reached formal closure.', leftX);
        doc.moveDown(0.2);
      }

      if (incident.reopens.length > 0) {
        for (const ro of incident.reopens) {
          ensureSpace(24);
          doc
            .font('Helvetica')
            .fontSize(8.5)
            .fillColor('#92400e')
            .text(
              `Reopened by ${cleanText(ro.reopenedByName)} at ${formatPktDateTime(ro.reopenedAt)}: ${cleanText(ro.reason)}`,
              leftX,
              doc.y,
              { width: pageWidth }
            );
          doc.moveDown(0.2);
        }
      }

      if (incident.postIncidentReview) {
        ensureSpace(36);
        doc
          .font('Helvetica-Bold')
          .fontSize(9)
          .fillColor('#0f172a')
          .text(
            `Post-Incident Review (Due ${formatPktDateTime(incident.postIncidentReview.dueAt)}${
              incident.postIncidentReview.overdue ? ' · OVERDUE' : ''
            })`,
            leftX,
            doc.y
          );
        doc
          .font('Helvetica')
          .fontSize(8.5)
          .fillColor('#334155')
          .text(
            incident.postIncidentReview.completedAt
              ? `Completed by ${cleanText(incident.postIncidentReview.authorName)} on ${formatPktDateTime(
                  incident.postIncidentReview.completedAt
                )}: ${cleanText(incident.postIncidentReview.body)}`
              : 'Pending completion.',
            leftX + 10,
            doc.y,
            { width: pageWidth - 10 }
          );
        doc.moveDown(0.25);
      }

      if (incident.legalDecision) {
        ensureSpace(28);
        doc
          .font('Helvetica-Bold')
          .fontSize(9)
          .fillColor('#0f172a')
          .text(
            `Legal & Regulatory Referral: ${incident.legalDecision.notificationNeeded ? 'Notification Required' : 'No External Notification Required'} (by ${cleanText(incident.legalDecision.decidedByName)})`,
            leftX,
            doc.y
          );
        doc
          .font('Helvetica')
          .fontSize(8.5)
          .fillColor('#334155')
          .text(cleanText(incident.legalDecision.note), leftX + 10, doc.y, { width: pageWidth - 10 });
        doc.moveDown(0.25);
      }

      if (incident.sharingApprovals.length > 0) {
        doc.font('Helvetica-Bold').fontSize(9).fillColor('#0f172a').text('Approved Sharing Disclosures', leftX);
        for (const sa of incident.sharingApprovals) {
          ensureSpace(20);
          doc
            .font('Helvetica')
            .fontSize(8.5)
            .fillColor('#334155')
            .text(
              `• ${sa.sharingLevel} to ${cleanText(sa.recipientLabel)} — approved by ${cleanText(sa.approvedByName)} on ${formatPktDateTime(sa.createdAt)}`,
              leftX + 6,
              doc.y,
              { width: pageWidth - 6 }
            );
        }
      }
    }

    // Add consistent page footers across all generated pages
    const range = doc.bufferedPageRange();
    for (let i = 0; i < range.count; i++) {
      doc.switchToPage(i);
      const footerY = doc.page.height - doc.page.margins.bottom + 14;
      doc
        .font('Helvetica')
        .fontSize(8)
        .fillColor('#64748b')
        .text(
          `TriageX · Signal in. Containment out. · ${incident.displayId} · IndusGrid Operations Synthetic Record`,
          leftX,
          footerY,
          { lineBreak: false }
        );
      doc
        .font('Helvetica')
        .fontSize(8)
        .fillColor('#64748b')
        .text(`Page ${i + 1} of ${range.count}`, leftX, footerY, {
          width: pageWidth,
          align: 'right',
          lineBreak: false,
        });
    }

    doc.end();
  });
}
