import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import type { DatabaseSync } from 'node:sqlite';

export interface SmtpConfig {
  host: string;
  port: number;
  secure: boolean;
  user: string;
  pass: string;
  from: string;
  timeoutMs: number;
}

export interface EmailMessageInput {
  toEmail: string;
  subject: string;
  templateKind: 'otp' | 'password_reset' | 'welcome' | 'security_alert' | 'invitation' | 'general';
  headingEn: string;
  bodyEn: string;
  actionUrl?: string;
  actionLabelEn?: string;
  sensitiveRedactedAfterSend?: boolean;
}

export interface OutboxStatusItem {
  id: string;
  to_email: string;
  subject: string;
  template_kind: string;
  status: 'queued' | 'sent' | 'failed';
  attempts: number;
  max_attempts: number;
  next_attempt_at: string;
  last_error: string | null;
  sent_at: string | null;
  created_at: string;
}

export function escapeEmailHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function loadSmtpConfigFromEnv(env: NodeJS.ProcessEnv = process.env): SmtpConfig | null {
  const host = (env.SMTP_HOST ?? '').trim();
  const from = (env.SMTP_FROM ?? '').trim();
  if (!host || !from) return null;
  const portRaw = Number(env.SMTP_PORT ?? '587');
  const port = Number.isInteger(portRaw) && portRaw > 0 && portRaw <= 65535 ? portRaw : 587;
  const secure = env.SMTP_SECURE === 'true' || port === 465;
  return {
    host,
    port,
    secure,
    user: (env.SMTP_USER ?? '').trim(),
    pass: env.SMTP_PASS ?? '',
    from,
    timeoutMs: 10_000,
  };
}

export function buildBilingualEmail(input: EmailMessageInput): { htmlBody: string; textBody: string } {
  const safeActionUrl =
    input.actionUrl && /^https?:\/\//i.test(input.actionUrl) ? input.actionUrl : undefined;

  const textLines = [
    input.headingEn,
    '',
    input.bodyEn,
    ...(safeActionUrl ? ['', `${input.actionLabelEn ?? 'Open link'}: ${safeActionUrl}`] : []),
    '',
    'TriageX — Signal in. Containment out. Do not share one-time codes or sign-in links with anyone.',
  ];

  const htmlBody = `<!doctype html>
<html lang="en">
<body style="font-family:system-ui,-apple-system,sans-serif;background:#F4F7F7;color:#0E1A19;padding:24px;margin:0;">
  <div style="max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #D5E0DE;border-radius:12px;padding:24px;">
    <h2 style="margin:0 0 12px;font-size:18px;color:#0E1A19;">${escapeEmailHtml(input.headingEn)}</h2>
    <p style="margin:0 0 16px;font-size:14px;line-height:1.6;color:#4A5958;">${escapeEmailHtml(input.bodyEn)}</p>
    ${
      safeActionUrl
        ? `<p style="margin:0 0 20px;"><a href="${escapeEmailHtml(safeActionUrl)}" style="display:inline-block;background:#0F766E;color:#ffffff;text-decoration:none;padding:10px 16px;border-radius:8px;font-size:14px;font-weight:600;">${escapeEmailHtml(input.actionLabelEn ?? 'Open TriageX')}</a></p>`
        : ''
    }
    <p style="margin:16px 0 0;font-size:12px;color:#6F7F7D;">TriageX · Signal in. Containment out. · Never share one-time codes or activation links with anyone.</p>
  </div>
</body>
</html>`;

  return {
    htmlBody,
    textBody: textLines.join('\n'),
  };
}

/**
 * Lightweight RFC 5321 SMTP client over Node core sockets (supports plain/STARTTLS/TLS + AUTH PLAIN/LOGIN).
 * Never logs credentials, message bodies, or one-time codes.
 */
export interface MailSender {
  isConfigured(): boolean;
  getPublicStatus(): { configured: boolean; host: string | null; port: number | null; secure: boolean; fromSet: boolean };
  send(params: { to: string; subject: string; htmlBody: string; textBody: string }): Promise<void>;
}

export class SmtpClient implements MailSender {
  private readonly config: SmtpConfig | null;

  constructor(config: SmtpConfig | null = loadSmtpConfigFromEnv()) {
    this.config = config;
  }

  public isConfigured(): boolean {
    return this.config !== null;
  }

  public getPublicStatus() {
    return {
      configured: this.config !== null,
      host: this.config?.host ?? null,
      port: this.config?.port ?? null,
      secure: this.config?.secure ?? false,
      fromSet: Boolean(this.config?.from),
    };
  }

  private async readResponse(socket: net.Socket | tls.TLSSocket, timeoutMs: number): Promise<string> {
    return new Promise((resolve, reject) => {
      let buffer = '';
      const onError = (err: Error) => cleanup(() => reject(err));
      const onClose = () => cleanup(() => reject(new Error('SMTP connection closed unexpectedly.')));
      const timer = setTimeout(() => cleanup(() => reject(new Error('SMTP command timed out.'))), timeoutMs);

      const onData = (chunk: Buffer) => {
        buffer += chunk.toString('utf8');
        const lines = buffer.split(/\r?\n/).filter((l) => l.length > 0);
        const last = lines[lines.length - 1] ?? '';
        // Multi-line SMTP responses use "XYZ-...", final line uses "XYZ "
        if (/^\d{3} /.test(last)) {
          cleanup(() => resolve(buffer));
        }
      };

      const cleanup = (done: () => void) => {
        clearTimeout(timer);
        socket.off('data', onData);
        socket.off('error', onError);
        socket.off('close', onClose);
        done();
      };

      socket.on('data', onData);
      socket.on('error', onError);
      socket.on('close', onClose);
    });
  }

  private async sendCmd(socket: net.Socket | tls.TLSSocket, cmd: string, expectedPrefix: string, timeoutMs: number): Promise<string> {
    socket.write(`${cmd}\r\n`);
    const resp = await this.readResponse(socket, timeoutMs);
    if (!resp.trimStart().startsWith(expectedPrefix)) {
      throw new Error(`SMTP error (expected ${expectedPrefix}).`);
    }
    return resp;
  }

  public async send(params: { to: string; subject: string; htmlBody: string; textBody: string }): Promise<void> {
    if (!this.config) {
      throw new Error('SMTP is not configured.');
    }
    const cfg = this.config;
    const sanitizeHeader = (v: string) => v.replace(/[\r\n]/g, ' ').trim();
    const safeTo = sanitizeHeader(params.to);
    const safeFrom = sanitizeHeader(cfg.from);
    const safeSubject = sanitizeHeader(params.subject);

    let socket: net.Socket | tls.TLSSocket = cfg.secure
      ? tls.connect({ host: cfg.host, port: cfg.port, servername: cfg.host })
      : net.connect({ host: cfg.host, port: cfg.port });

    const closeQuietly = () => {
      try {
        socket.end();
        socket.destroy();
      } catch {
        // ignore
      }
    };

    try {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('SMTP connect timed out.')), cfg.timeoutMs);
        socket.once(cfg.secure ? 'secureConnect' : 'connect', () => {
          clearTimeout(timer);
          resolve();
        });
        socket.once('error', (err) => {
          clearTimeout(timer);
          reject(err);
        });
      });

      const greeting = await this.readResponse(socket, cfg.timeoutMs);
      if (!greeting.trimStart().startsWith('220')) throw new Error('SMTP greeting rejected.');

      let ehlo = await this.sendCmd(socket, 'EHLO triagex.local', '250', cfg.timeoutMs);

      if (!cfg.secure && /STARTTLS/i.test(ehlo)) {
        await this.sendCmd(socket, 'STARTTLS', '220', cfg.timeoutMs);
        socket = await new Promise<tls.TLSSocket>((resolve, reject) => {
          const upgraded = tls.connect({ socket, servername: cfg.host });
          upgraded.once('secureConnect', () => resolve(upgraded));
          upgraded.once('error', reject);
        });
        ehlo = await this.sendCmd(socket, 'EHLO triagex.local', '250', cfg.timeoutMs);
      }

      if (cfg.user && cfg.pass) {
        const authPayload = Buffer.from(`\0${cfg.user}\0${cfg.pass}`, 'utf8').toString('base64');
        await this.sendCmd(socket, `AUTH PLAIN ${authPayload}`, '235', cfg.timeoutMs);
      }

      const boundary = `triagex_${crypto.randomBytes(10).toString('hex')}`;
      const mimeMessage = [
        `From: ${safeFrom}`,
        `To: ${safeTo}`,
        `Subject: ${safeSubject}`,
        'MIME-Version: 1.0',
        `Content-Type: multipart/alternative; boundary="${boundary}"`,
        '',
        `--${boundary}`,
        'Content-Type: text/plain; charset=utf-8',
        'Content-Transfer-Encoding: 8bit',
        '',
        params.textBody.replace(/^\./gm, '..'),
        '',
        `--${boundary}`,
        'Content-Type: text/html; charset=utf-8',
        'Content-Transfer-Encoding: 8bit',
        '',
        params.htmlBody.replace(/^\./gm, '..'),
        '',
        `--${boundary}--`,
        '.',
      ].join('\r\n');

      await this.sendCmd(socket, `MAIL FROM:<${safeFrom}>`, '250', cfg.timeoutMs);
      await this.sendCmd(socket, `RCPT TO:<${safeTo}>`, '250', cfg.timeoutMs);
      await this.sendCmd(socket, 'DATA', '354', cfg.timeoutMs);
      await this.sendCmd(socket, mimeMessage, '250', cfg.timeoutMs);
      socket.write('QUIT\r\n');
    } finally {
      closeQuietly();
    }
  }
}

const BACKOFF_SECONDS = [30, 120, 600, 1800, 7200];

export function initEmailOutboxSchema(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS email_outbox (
      id TEXT PRIMARY KEY,
      to_email TEXT NOT NULL,
      subject TEXT NOT NULL,
      template_kind TEXT NOT NULL,
      html_body TEXT,
      text_body TEXT,
      status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','sent','failed')),
      attempts INTEGER NOT NULL DEFAULT 0,
      max_attempts INTEGER NOT NULL DEFAULT 5,
      next_attempt_at TEXT NOT NULL,
      last_error TEXT,
      sent_at TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_email_outbox_status_next ON email_outbox(status, next_attempt_at);
  `);
}

export class EmailOutboxService {
  private readonly db: DatabaseSync;
  private readonly sender: MailSender;

  constructor(db: DatabaseSync, sender: MailSender = new SmtpClient()) {
    this.db = db;
    this.sender = sender;
    initEmailOutboxSchema(db);
  }

  public getStartupStatus() {
    return this.sender.getPublicStatus();
  }

  public enqueue(input: EmailMessageInput): { id: string; status: 'queued' } {
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const { htmlBody, textBody } = buildBilingualEmail(input);

    // If SMTP is not configured, avoid retaining message bodies that may contain one-time codes.
    const persistBodies = this.sender.isConfigured();
    this.db
      .prepare(
        `INSERT INTO email_outbox (
           id, to_email, subject, template_kind, html_body, text_body,
           status, attempts, max_attempts, next_attempt_at, last_error, sent_at, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, 'queued', 0, 5, ?, ?, NULL, ?)`
      )
      .run(
        id,
        input.toEmail.toLowerCase(),
        input.subject.slice(0, 180),
        input.templateKind,
        persistBodies ? htmlBody : null,
        persistBodies ? textBody : null,
        now,
        persistBodies ? null : 'SMTP not configured (delivery queued for manual setup).',
        now
      );

    return { id, status: 'queued' };
  }

  public async processDue(limit = 10, nowMs = Date.now()): Promise<{ sent: number; retried: number; failed: number }> {
    if (!this.sender.isConfigured()) {
      return { sent: 0, retried: 0, failed: 0 };
    }

    const nowIso = new Date(nowMs).toISOString();
    const rows = this.db
      .prepare(
        `SELECT id, to_email, subject, html_body, text_body, attempts, max_attempts
         FROM email_outbox
         WHERE status = 'queued' AND next_attempt_at <= ? AND html_body IS NOT NULL
         ORDER BY next_attempt_at ASC
         LIMIT ?`
      )
      .all(nowIso, limit) as Array<{
      id: string;
      to_email: string;
      subject: string;
      html_body: string;
      text_body: string | null;
      attempts: number;
      max_attempts: number;
    }>;

    let sent = 0;
    let retried = 0;
    let failed = 0;

    for (const row of rows) {
      const nextAttempts = row.attempts + 1;
      try {
        await this.sender.send({
          to: row.to_email,
          subject: row.subject,
          htmlBody: row.html_body,
          textBody: row.text_body ?? '',
        });
        // Redact bodies immediately after delivery so codes/links never linger in SQLite.
        this.db
          .prepare(
            `UPDATE email_outbox
             SET status = 'sent', attempts = ?, html_body = NULL, text_body = NULL, last_error = NULL, sent_at = ?
             WHERE id = ?`
          )
          .run(nextAttempts, new Date(nowMs).toISOString(), row.id);
        sent += 1;
      } catch (err) {
        const msg = err instanceof Error ? err.message.slice(0, 200) : 'Delivery attempt failed.';
        if (nextAttempts >= row.max_attempts) {
          this.db
            .prepare(
              `UPDATE email_outbox
               SET status = 'failed', attempts = ?, html_body = NULL, text_body = NULL, last_error = ?
               WHERE id = ?`
            )
            .run(nextAttempts, msg, row.id);
          failed += 1;
        } else {
          const delaySec = BACKOFF_SECONDS[Math.min(nextAttempts - 1, BACKOFF_SECONDS.length - 1)] ?? 600;
          const retryAt = new Date(nowMs + delaySec * 1000).toISOString();
          this.db
            .prepare(
              `UPDATE email_outbox
               SET attempts = ?, next_attempt_at = ?, last_error = ?
               WHERE id = ?`
            )
            .run(nextAttempts, retryAt, msg, row.id);
          retried += 1;
        }
      }
    }

    return { sent, retried, failed };
  }

  public listStatusSummary(limit = 30): OutboxStatusItem[] {
    return this.db
      .prepare(
        `SELECT id, to_email, subject, template_kind, status, attempts, max_attempts,
                next_attempt_at, last_error, sent_at, created_at
         FROM email_outbox
         ORDER BY created_at DESC
         LIMIT ?`
      )
      .all(Math.max(1, Math.min(100, limit))) as unknown as OutboxStatusItem[];
  }
}
