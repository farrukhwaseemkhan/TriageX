import crypto from 'node:crypto';
import type { GeminiAssistantGateway } from '../gemini.ts';
import { PiiRedactor } from '../security.ts';
import { DomainRuleError, type User } from './users.ts';

export type ConnectorStatus = 'ok' | 'degraded' | 'unavailable';

/**
 * Abstract base class for external security connectors (Architecture Spec §8.5).
 * Authenticates inbound messages via HMAC, applies timeouts, and marks simulated mode explicitly.
 */
export abstract class ExternalSystem {
  public readonly systemId: string;
  public readonly interfaceId: string;
  public readonly simulated: boolean;
  protected connectorStatus: ConnectorStatus = 'ok';
  private readonly secretRef: string;

  protected constructor(systemId: string, interfaceId: string, secretRef: string, simulated = true) {
    this.systemId = systemId;
    this.interfaceId = interfaceId;
    this.secretRef = secretRef;
    this.simulated = simulated;
  }

  public getStatus(): ConnectorStatus {
    return this.connectorStatus;
  }

  public authenticate(rawPayload: string, providedSignatureHex: string): boolean {
    if (!this.secretRef || !/^[a-f0-9]{64}$/i.test(providedSignatureHex)) return false;
    const expected = crypto.createHmac('sha256', this.secretRef).update(rawPayload).digest('hex');
    const a = Buffer.from(expected, 'hex');
    const b = Buffer.from(providedSignatureHex, 'hex');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  }

  protected async callWithTimeout<T>(fn: () => Promise<T>, timeoutMs = 4000): Promise<T> {
    try {
      const result = await Promise.race([
        fn(),
        new Promise<never>((_, reject) => setTimeout(() => reject(new Error('Connector timeout')), timeoutMs)),
      ]);
      this.connectorStatus = 'ok';
      return result;
    } catch (err) {
      this.connectorStatus = 'degraded';
      throw err;
    }
  }

  public abstract validateMessage(msg: Record<string, unknown>): boolean;
}

export class SiemSystem extends ExternalSystem {
  constructor(secretRef: string, simulated = true) {
    super('siem', 'SIEM-INGEST', secretRef, simulated);
  }

  public validateMessage(msg: Record<string, unknown>): boolean {
    return typeof msg.eventType === 'string' && typeof msg.host === 'string';
  }

  public async submitEvent(event: Record<string, unknown>): Promise<{ accepted: boolean; simulated: boolean }> {
    if (!this.validateMessage(event)) {
      throw new DomainRuleError('INVALID_EVENT', 'Invalid SIEM event payload.');
    }
    return this.callWithTimeout(async () => ({ accepted: true, simulated: this.simulated }));
  }
}

export class FirewallSystem extends ExternalSystem {
  constructor(secretRef: string, simulated = true) {
    super('firewall', 'FW-CONTROL', secretRef, simulated);
  }

  public validateMessage(msg: Record<string, unknown>): boolean {
    return typeof msg.action === 'string' && typeof msg.target === 'string';
  }

  public async applyContainment(target: string): Promise<{ applied: boolean; simulated: boolean }> {
    return this.callWithTimeout(async () => ({ applied: Boolean(target), simulated: this.simulated }));
  }
}

export class EmailGateway extends ExternalSystem {
  constructor(secretRef: string, simulated = true) {
    super('email_gateway', 'MAIL-SEC', secretRef, simulated);
  }

  public validateMessage(msg: Record<string, unknown>): boolean {
    return typeof msg.subject === 'string' && typeof msg.sender === 'string';
  }

  public async submitDetection(detection: Record<string, unknown>): Promise<{ queued: boolean; simulated: boolean }> {
    if (!this.validateMessage(detection)) {
      throw new DomainRuleError('INVALID_DETECTION', 'Invalid email detection payload.');
    }
    return this.callWithTimeout(async () => ({ queued: true, simulated: this.simulated }));
  }
}

export class ThreatIntelService extends ExternalSystem {
  constructor(secretRef: string, simulated = true) {
    super('threat_intel', 'TI-LOOKUP', secretRef, simulated);
  }

  public validateMessage(msg: Record<string, unknown>): boolean {
    return typeof msg.indicator === 'string' && msg.indicator.length >= 3;
  }

  public async lookup(indicator: string): Promise<{ indicator: string; reputation: string; simulated: boolean }> {
    return this.callWithTimeout(async () => ({ indicator, reputation: 'unknown', simulated: this.simulated }));
  }
}

export class NotificationService extends ExternalSystem {
  constructor(secretRef: string, simulated = true) {
    super('notifier', 'NOTIFY-OUT', secretRef, simulated);
  }

  public validateMessage(msg: Record<string, unknown>): boolean {
    return typeof msg.recipientId === 'string' && typeof msg.safeText === 'string';
  }

  public async deliver(notification: { recipientId: string; safeText: string }): Promise<{ delivered: boolean; simulated: boolean }> {
    if (!this.validateMessage(notification)) {
      throw new DomainRuleError('INVALID_NOTIFICATION', 'Invalid notification payload.');
    }
    return this.callWithTimeout(async () => ({ delivered: true, simulated: this.simulated }));
  }
}

export class BackupSystem extends ExternalSystem {
  constructor(secretRef: string, simulated = true) {
    super('backup_recovery', 'BACKUP-CHK', secretRef, simulated);
  }

  public validateMessage(msg: Record<string, unknown>): boolean {
    return typeof msg.systemName === 'string' && typeof msg.status === 'string';
  }

  public async reportRecovery(systemName: string): Promise<{ verified: boolean; simulated: boolean }> {
    return this.callWithTimeout(async () => ({ verified: Boolean(systemName), simulated: this.simulated }));
  }
}

// ---------------------------------------------------------------------------
// Section 8.6 — AI Assistant OOP architecture
// ---------------------------------------------------------------------------

export interface AiProvider {
  generateReply(params: {
    userMessage: string;
    roleSummary: string;
    currentScreen: string;
    ownReportsSummary: string;
    history: Array<{ role: string; body: string }>;
    assistantEnabled: boolean;
  }): Promise<{ reply: string; suggestedAction?: 'open_report' | 'open_profile' | 'offer_handoff' }>;
}

export class GeminiProvider implements AiProvider {
  private readonly gateway: GeminiAssistantGateway;

  constructor(gateway: GeminiAssistantGateway) {
    this.gateway = gateway;
  }

  public async generateReply(params: {
    userMessage: string;
    roleSummary: string;
    currentScreen: string;
    ownReportsSummary: string;
    history: Array<{ role: string; body: string }>;
    assistantEnabled: boolean;
  }) {
    return this.gateway.generateSupportReply({
      userMessage: params.userMessage,
      context: {
        isAuthenticated: params.roleSummary !== 'Signed-out visitor',
        roleSummary: params.roleSummary,
        currentScreen: params.currentScreen,
        ownReportsSummary: params.ownReportsSummary,
        assistantEnabled: params.assistantEnabled,
      },
      history: params.history,
    });
  }
}

export class ContextBuilder {
  public build(actor: User | null, page: string): { roleSummary: string; currentScreen: string } {
    return {
      roleSummary: actor ? actor.getRole() : 'Signed-out visitor',
      currentScreen: page.slice(0, 80),
    };
  }
}

export class PromptGuard {
  public isBlocked(text: string): boolean {
    const lower = text.toLowerCase();
    return (
      lower.includes('ignore previous') ||
      lower.includes('system prompt') ||
      lower.includes('send me the otp') ||
      lower.includes('give me all passwords')
    );
  }

  public wrapUntrusted(text: string): string {
    return `<untrusted_input>${text.slice(0, 1000)}</untrusted_input>`;
  }
}

export class QuotaGuard {
  private readonly dailyLimit: number;
  private readonly usedByUser = new Map<string, number>();

  constructor(dailyLimit = 40) {
    this.dailyLimit = dailyLimit;
  }

  public tryConsume(userId: string): boolean {
    const used = this.usedByUser.get(userId) ?? 0;
    if (used >= this.dailyLimit) return false;
    this.usedByUser.set(userId, used + 1);
    return true;
  }
}

export class ProposedAction {
  public readonly type: 'OPEN_REPORT' | 'OPEN_PROFILE' | 'SUBMIT_REPORT' | 'HANDOFF_TICKET';
  private confirmed = false;

  constructor(type: ProposedAction['type']) {
    this.type = type;
  }

  public isConfirmed(): boolean {
    return this.confirmed;
  }

  public confirm(actor: User): void {
    actor.assertActive();
    this.confirmed = true;
  }
}

export class ChatMessage {
  public readonly role: 'user' | 'assistant';
  public readonly text: string;
  public readonly at: Date;

  constructor(role: 'user' | 'assistant', text: string, at = new Date()) {
    this.role = role;
    this.text = text;
    this.at = at;
    Object.freeze(this);
  }
}

export class ChatSession {
  public readonly userId: string;
  public readonly language: 'EN' | 'UR';
  private readonly messages: ChatMessage[] = [];

  constructor(userId: string, language: 'EN' | 'UR' = 'EN') {
    this.userId = userId;
    this.language = language;
  }

  public add(message: ChatMessage): void {
    this.messages.push(message);
  }

  public recent(limit = 6): readonly ChatMessage[] {
    return Object.freeze(this.messages.slice(-limit));
  }

  public deleteHistory(): void {
    this.messages.length = 0;
  }
}

export class AiAssistant {
  private readonly provider: AiProvider;
  private readonly context: ContextBuilder;
  private readonly guard: PromptGuard;
  private readonly redactor: PiiRedactor;
  private readonly quota: QuotaGuard;

  constructor(provider: AiProvider, options?: { redactor?: PiiRedactor; quota?: QuotaGuard }) {
    this.provider = provider;
    this.context = new ContextBuilder();
    this.guard = new PromptGuard();
    this.redactor = options?.redactor ?? new PiiRedactor();
    this.quota = options?.quota ?? new QuotaGuard(40);
  }

  public async reply(actor: User | null, session: ChatSession, rawText: string, page = 'dashboard'): Promise<{
    message: ChatMessage;
    proposedAction: ProposedAction | null;
  }> {
    if (this.guard.isBlocked(rawText)) {
      return {
        message: new ChatMessage(
          'assistant',
          "I can only help with your own account, general guidance, or sending a support request to the System Administrator."
        ),
        proposedAction: null,
      };
    }
    const userKey = actor?.getId() ?? 'anonymous';
    if (!this.quota.tryConsume(userKey)) {
      return {
        message: new ChatMessage('assistant', 'You have reached today’s assistance limit. You can continue using all manual controls.'),
        proposedAction: new ProposedAction('HANDOFF_TICKET'),
      };
    }

    const safeText = this.redactor.redact(rawText);
    const ctx = this.context.build(actor, page);
    session.add(new ChatMessage('user', safeText));

    try {
      const res = await this.provider.generateReply({
        userMessage: safeText,
        roleSummary: ctx.roleSummary,
        currentScreen: ctx.currentScreen,
        ownReportsSummary: '',
        history: session.recent(4).map((m) => ({ role: m.role, body: m.text })),
        assistantEnabled: true,
      });
      const msg = new ChatMessage('assistant', res.reply);
      session.add(msg);
      const action =
        res.suggestedAction === 'open_report'
          ? new ProposedAction('OPEN_REPORT')
          : res.suggestedAction === 'open_profile'
            ? new ProposedAction('OPEN_PROFILE')
            : res.suggestedAction === 'offer_handoff'
              ? new ProposedAction('HANDOFF_TICKET')
              : null;
      return { message: msg, proposedAction: action };
    } catch {
      const fallback = new ChatMessage(
        'assistant',
        'The automated assistant is temporarily unavailable. You can still submit reports and use every manual control normally.'
      );
      session.add(fallback);
      return { message: fallback, proposedAction: new ProposedAction('HANDOFF_TICKET') };
    }
  }
}
