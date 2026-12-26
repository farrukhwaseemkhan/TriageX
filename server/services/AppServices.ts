import { z } from 'zod';
import {
  AccessPolicy,
  ActorFactory,
  AiAssistant,
  ApprovalFormService,
  BackupSystem,
  DocumentService,
  EmailGateway,
  FirewallSystem,
  GeminiProvider,
  NotificationService,
  SiemSystem,
  ThreatIntelService,
} from '../domain/index.ts';
import { defaultGeminiGateway, type GeminiAssistantGateway } from '../gemini.ts';
import { AvatarStorageService, SecurityHardeningMigration, TotpReplayGuard } from '../hardening.ts';
import { canSeeConfidentialReporter, getRoleCapabilitiesSummary, hasPermission } from '../permissions.ts';
import { defaultReceiptPdfBuilder, type AcknowledgementReceiptPdfBuilder } from '../receiptPdf.ts';
import {
  canApproveAction,
  canAssign,
  canClose,
  canReopen,
  canSetSeverity,
  canTransition,
  canTriage,
  computeTriageDueAt,
  isDuplicateCandidate,
  maskReporter,
} from '../rules.ts';
import {
  defaultCryptoService,
  defaultFileGuard,
  defaultPiiRedactor,
  defaultRateLimiter,
  defaultTotpAuthenticator,
  type CryptoService,
  type FileGuard,
  type PiiRedactor,
  type RateLimiter,
  type TotpAuthenticator,
} from '../security.ts';
import type { DatabaseSync } from 'node:sqlite';

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  CIMS_SESSION_SECRET: z.string().optional(),
  CIMS_JOB_ENVELOPE_SECRET: z.string().optional(),
  GEMINI_API_KEY: z.string().optional(),
  GEMINI_PRIMARY_MODEL: z.string().optional(),
  GEMINI_FALLBACK_MODEL: z.string().optional(),
});

/**
 * Validates runtime environment variables cleanly at startup without logging
 * or exposing any secret value (Fix 9).
 */
const EMAIL_CHECK = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export class EnvironmentConfigValidator {
  public validate(env: NodeJS.ProcessEnv = process.env): {
    nodeEnv: 'development' | 'production' | 'test';
    hasCustomSessionSecret: boolean;
    hasAiKey: boolean;
    warnings: string[];
    errors: string[];
  } {
    const parsed = envSchema.safeParse(env);
    const warnings: string[] = [];
    const errors: string[] = [];
    if (!parsed.success) {
      warnings.push('NODE_ENV is unrecognized; defaulting to development.');
    }
    const nodeEnv = parsed.success ? parsed.data.NODE_ENV : 'development';
    const sessionSecret = (env.CIMS_SESSION_SECRET ?? '').trim();
    const setupSecret = (env.ADMIN_SETUP_SECRET ?? '').trim();
    const adminEmail = (env.CIMS_ADMIN_EMAIL ?? '').trim();
    const hasCustomSessionSecret = sessionSecret.length >= 32;

    if (nodeEnv === 'production') {
      if (sessionSecret.length < 32) {
        errors.push('CIMS_SESSION_SECRET is required in production and must be at least 32 characters.');
      }
      if (setupSecret.length < 16) {
        errors.push('ADMIN_SETUP_SECRET is required in production and must be at least 16 characters.');
      }
      if (!EMAIL_CHECK.test(adminEmail)) {
        errors.push('CIMS_ADMIN_EMAIL is required in production and must be a valid email address.');
      }
    } else if (!hasCustomSessionSecret) {
      warnings.push('CIMS_SESSION_SECRET is unset or short; using local persistent .session_secret for non-production mode.');
    }

    return {
      nodeEnv,
      hasCustomSessionSecret,
      hasAiKey: Boolean(env.GEMINI_API_KEY?.trim()),
      warnings,
      errors,
    };
  }
}

/**
 * OOP facade over role capabilities and confidential-reporter visibility rules.
 */
export class CimsPermissions {
  public hasPermission = hasPermission;
  public canSeeConfidentialReporter = canSeeConfidentialReporter;
  public getCapabilitiesSummary = getRoleCapabilitiesSummary;
}

/**
 * OOP facade over incident lifecycle transitions, SoD, and duplicate detection rules.
 */
export class IncidentLifecyclePolicy {
  public canTriage = canTriage;
  public canAssign = canAssign;
  public canSetSeverity = canSetSeverity;
  public canTransition = canTransition;
  public canApproveAction = canApproveAction;
  public canClose = canClose;
  public canReopen = canReopen;
  public computeTriageDueAt = computeTriageDueAt;
  public isDuplicateCandidate = isDuplicateCandidate;
  public maskReporter = maskReporter;
}

/**
 * Central OOP service container assembling core CIMS subsystems.
 */
export class CimsServiceContainer {
  public readonly env: EnvironmentConfigValidator;
  public readonly crypto: CryptoService;
  public readonly totp: TotpAuthenticator;
  public readonly rateLimiter: RateLimiter;
  public readonly redactor: PiiRedactor;
  public readonly fileGuard: FileGuard;
  public readonly totpReplayGuard: TotpReplayGuard;
  public readonly avatarStorage: AvatarStorageService;
  public readonly aiGateway: GeminiAssistantGateway;
  public readonly receiptPdf: AcknowledgementReceiptPdfBuilder;
  public readonly permissions: CimsPermissions;
  public readonly lifecycle: IncidentLifecyclePolicy;
  public readonly actorFactory: ActorFactory;
  public readonly accessPolicy: AccessPolicy;
  public readonly documentService: DocumentService;
  public readonly approvalFormService: ApprovalFormService;
  public readonly aiAssistant: AiAssistant;
  public readonly connectors: {
    siem: SiemSystem;
    firewall: FirewallSystem;
    emailGateway: EmailGateway;
    threatIntel: ThreatIntelService;
    notifier: NotificationService;
    backup: BackupSystem;
  };

  constructor(db: DatabaseSync) {
    this.env = new EnvironmentConfigValidator();
    this.crypto = defaultCryptoService;
    this.totp = defaultTotpAuthenticator;
    this.rateLimiter = defaultRateLimiter;
    this.redactor = defaultPiiRedactor;
    this.fileGuard = defaultFileGuard;
    this.totpReplayGuard = new TotpReplayGuard(db, this.totp);
    this.avatarStorage = new AvatarStorageService(db);
    this.aiGateway = defaultGeminiGateway;
    this.receiptPdf = defaultReceiptPdfBuilder;
    this.permissions = new CimsPermissions();
    this.lifecycle = new IncidentLifecyclePolicy();
    this.actorFactory = new ActorFactory();
    this.accessPolicy = new AccessPolicy();
    this.documentService = new DocumentService();
    this.approvalFormService = new ApprovalFormService();
    this.aiAssistant = new AiAssistant(new GeminiProvider(this.aiGateway), { redactor: this.redactor });
    const connectorSecret = process.env.CIMS_JOB_ENVELOPE_SECRET ?? '';
    this.connectors = {
      siem: new SiemSystem(connectorSecret, true),
      firewall: new FirewallSystem(connectorSecret, true),
      emailGateway: new EmailGateway(connectorSecret, true),
      threatIntel: new ThreatIntelService(connectorSecret, true),
      notifier: new NotificationService(connectorSecret, true),
      backup: new BackupSystem(connectorSecret, true),
    };
  }

  public applyMigrations(db: DatabaseSync): void {
    new SecurityHardeningMigration(db).apply();
  }
}
