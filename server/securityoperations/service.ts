import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import {
  computeMerkleRoot,
  computeSha256,
  decryptField,
  encryptField,
  getActiveKeyId,
  registerMasterKey,
  rotateFieldEnvelope,
  type EncryptedEnvelope,
} from './crypto.ts';

export type RiskClass = 'passive' | 'low' | 'medium' | 'prohibited';

const SHELL_META_RE = /[;&|`$<>\\(){}\[\]\n\r'"]/;
const PROHIBITED_TYPES = new Set([
  'exploit',
  'exploitation',
  'brute_force',
  'password_crack',
  'dos',
  'ddos',
  'phishing',
  'malware_exec',
  'malware_create',
]);

const FORBIDDEN_IP_RANGES = [
  /^169\.254\./, // Link-local / cloud metadata
  /^100\.100\.100\.200$/, // Alibaba metadata
  /^fd00:ec2::254/i, // AWS IPv6 metadata
];

const LAB_ALLOWED_PREFIXES = ['127.', '10.200.', '172.30.', '192.0.2.', '198.51.100.', '203.0.113.'];

export class JobRiskClassifier {
  static classify(jobType: string): RiskClass {
    const normalized = jobType.trim().toLowerCase();
    if (PROHIBITED_TYPES.has(normalized)) return 'prohibited';
    if (normalized === 'log_analysis' || normalized === 'hash_check' || normalized === 'yara_static') {
      return 'passive';
    }
    if (normalized === 'reachability' || normalized === 'tls_check' || normalized === 'http_headers' || normalized === 'dns_lookup') {
      return 'low';
    }
    if (normalized === 'port_service_discovery') {
      return 'medium';
    }
    return 'prohibited';
  }
}

export class ScopeGuard {
  constructor(private readonly db: DatabaseSync) {}

  validateTarget(params: {
    assetId: string;
    profileId: string;
    nowIso?: string;
    maxTargets?: number;
    labModeOnly?: boolean;
  }): { ok: true; hostname: string; ipAddress: string } | { ok: false; reason: string } {
    const nowIso = params.nowIso ?? new Date().toISOString();
    const asset = this.db
      .prepare('SELECT id, hostname, ip_address, environment, status FROM secops_assets WHERE id = ? LIMIT 1')
      .get(params.assetId) as
      | { id: string; hostname: string; ip_address: string; environment: string; status: string }
      | undefined;

    if (!asset) {
      return { ok: false, reason: 'Target asset is not in the authorized asset inventory.' };
    }
    if (asset.status !== 'active') {
      return { ok: false, reason: 'Target asset is not active.' };
    }
    if (SHELL_META_RE.test(asset.hostname) || SHELL_META_RE.test(asset.ip_address)) {
      return { ok: false, reason: 'Target contains disallowed shell metacharacters.' };
    }
    for (const rx of FORBIDDEN_IP_RANGES) {
      if (rx.test(asset.ip_address)) {
        return { ok: false, reason: 'Target is in a forbidden link-local or cloud-metadata range.' };
      }
    }
    if (params.labModeOnly !== false && asset.environment === 'production') {
      return { ok: false, reason: 'Lab mode is enabled: production targets are refused.' };
    }
    if (params.labModeOnly !== false && !LAB_ALLOWED_PREFIXES.some((p) => asset.ip_address.startsWith(p))) {
      return { ok: false, reason: 'Lab mode permits only loopback or RFC 5737 / lab ranges.' };
    }

    const auth = this.db
      .prepare(
        `SELECT id, valid_from, valid_to, allowed_profiles_json, revoked_at
         FROM secops_authorized_targets
         WHERE asset_id = ? AND revoked_at IS NULL AND valid_from <= ? AND valid_to >= ?
         LIMIT 1`
      )
      .get(asset.id, nowIso, nowIso) as
      | { id: string; allowed_profiles_json: string }
      | undefined;

    if (!auth) {
      return { ok: false, reason: 'Asset lacks an active written authorization or ownership proof.' };
    }
    const allowedProfiles = JSON.parse(auth.allowed_profiles_json || '[]') as string[];
    if (allowedProfiles.length > 0 && !allowedProfiles.includes(params.profileId)) {
      return { ok: false, reason: 'Requested scan profile is not permitted for this authorized target.' };
    }
    return { ok: true, hostname: asset.hostname, ipAddress: asset.ip_address };
  }
}

export class SignedJobEnvelope {
  constructor(private readonly secret: string) {}

  sign(payload: {
    jobId: string;
    profileId: string;
    targetAssetIds: string[];
    allowedArgs: string[];
    expiresAt: string;
    nonce?: string;
  }): { nonce: string; signature: string; signatureHash: string; canonicalPayload: string } {
    const nonce = payload.nonce ?? crypto.randomBytes(16).toString('hex');
    const canonicalPayload = JSON.stringify({
      jobId: payload.jobId,
      profileId: payload.profileId,
      targetAssetIds: [...payload.targetAssetIds].sort(),
      allowedArgs: payload.allowedArgs,
      expiresAt: payload.expiresAt,
      nonce,
    });
    const signature = crypto.createHmac('sha256', this.secret).update(canonicalPayload).digest('hex');
    const signatureHash = computeSha256(signature);
    return { nonce, signature, signatureHash, canonicalPayload };
  }

  verify(params: {
    canonicalPayload: string;
    signature: string;
    expectedSignatureHash: string;
    nowIso?: string;
    usedAt: string | null;
  }): { ok: true } | { ok: false; reason: string } {
    if (params.usedAt) {
      return { ok: false, reason: 'Job envelope nonce has already been consumed (replay blocked).' };
    }
    const expectedSig = crypto.createHmac('sha256', this.secret).update(params.canonicalPayload).digest('hex');
    const a = Buffer.from(expectedSig, 'hex');
    const b = Buffer.from(params.signature, 'hex');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return { ok: false, reason: 'Job envelope signature verification failed.' };
    }
    if (computeSha256(params.signature) !== params.expectedSignatureHash) {
      return { ok: false, reason: 'Job envelope signature hash mismatch.' };
    }
    const parsed = JSON.parse(params.canonicalPayload) as { expiresAt: string };
    const nowIso = params.nowIso ?? new Date().toISOString();
    if (parsed.expiresAt < nowIso) {
      return { ok: false, reason: 'Job envelope has expired.' };
    }
    return { ok: true };
  }
}

export class SocPipeline {
  static computeAlertPriority(params: {
    severity: 'low' | 'medium' | 'high' | 'critical';
    assetCriticality: number; // 1..5
    intelBoost: number; // 0..20
    confidence: number; // 0..1
    ageHours: number;
  }): number {
    const base = { low: 22, medium: 46, high: 70, critical: 88 }[params.severity];
    const critWeight = 0.75 + Math.min(5, Math.max(1, params.assetCriticality)) * 0.08;
    const decay = Math.max(0.55, 1 - Math.max(0, params.ageHours) / 168);
    const raw = (base * critWeight + Math.min(20, Math.max(0, params.intelBoost))) * (0.65 + 0.35 * params.confidence) * decay;
    return Math.min(100, Math.max(0, Math.round(raw)));
  }

  static buildFingerprint(source: string, eventType: string, host: string, indicator?: string | null): string {
    return computeSha256(`${source}|${eventType}|${host.toLowerCase()}|${(indicator ?? '').toLowerCase()}`).slice(0, 24);
  }

  static testRule(rule: {
    definition: { matchEventType: string; minSeverity?: string };
    mustMatch: Array<{ eventType: string; host: string }>;
    mustNotMatch: Array<{ eventType: string; host: string }>;
  }): { passed: boolean; failures: string[] } {
    const failures: string[] = [];
    for (const ev of rule.mustMatch) {
      if (ev.eventType !== rule.definition.matchEventType) {
        failures.push(`Expected match failed for eventType=${ev.eventType}`);
      }
    }
    for (const ev of rule.mustNotMatch) {
      if (ev.eventType === rule.definition.matchEventType) {
        failures.push(`Unexpected match for eventType=${ev.eventType}`);
      }
    }
    return { passed: failures.length === 0, failures };
  }
}

export class VulnerabilityEngine {
  static computeRiskScore(params: {
    cvssScore: number; // 0..10
    epssScore: number; // 0..1
    knownExploited: boolean;
    assetCriticality: number; // 1..5
    internetFacing: boolean;
    hasCompensatingControl: boolean;
  }): number {
    let score = params.cvssScore * 6.5; // up to 65
    score += params.epssScore * 15; // up to 15
    if (params.knownExploited) score += 20;
    score += (Math.min(5, Math.max(1, params.assetCriticality)) - 1) * 3; // 0..12
    if (params.internetFacing) score += 8;
    if (params.hasCompensatingControl) score -= 12;
    return Math.min(100, Math.max(0, Math.round(score)));
  }

  static slaDaysForRisk(riskScore: number): number {
    if (riskScore >= 80) return 7;
    if (riskScore >= 60) return 30;
    if (riskScore >= 35) return 60;
    return 90;
  }
}

export class ForensicsEngine {
  static defang(value: string): string {
    return value
      .replace(/^https?:\/\//i, (m) => m.replace('http', 'hxxp'))
      .replace(/\./g, '[.]');
  }

  static extractIndicators(text: string): Array<{ type: 'ipv4' | 'domain' | 'url' | 'sha256' | 'email'; defanged: string }> {
    const found: Array<{ type: 'ipv4' | 'domain' | 'url' | 'sha256' | 'email'; defanged: string }> = [];
    const seen = new Set<string>();
    const add = (type: 'ipv4' | 'domain' | 'url' | 'sha256' | 'email', raw: string) => {
      const defanged = type === 'sha256' ? raw.toLowerCase() : ForensicsEngine.defang(raw);
      const key = `${type}:${defanged}`;
      if (!seen.has(key)) {
        seen.add(key);
        found.push({ type, defanged });
      }
    };
    for (const m of text.matchAll(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g)) {
      add('ipv4', m[0]);
    }
    for (const m of text.matchAll(/\b[a-f0-9]{64}\b/gi)) {
      add('sha256', m[0]);
    }
    for (const m of text.matchAll(/\bhttps?:\/\/[^\s"'<>]+/gi)) {
      add('url', m[0]);
    }
    for (const m of text.matchAll(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g)) {
      add('email', m[0]);
    }
    return found;
  }

  static buildTimelineSortKey(eventTimeUtcIso: string, clockOffsetSeconds: number, tieBreakerId: string): string {
    const adjustedMs = new Date(eventTimeUtcIso).getTime() + clockOffsetSeconds * 1000;
    return `${new Date(adjustedMs).toISOString()}::${tieBreakerId}`;
  }
}

export class PentestEngine {
  private static readonly TRANSITIONS: Record<string, string[]> = {
    planned: ['approved'],
    approved: ['in_progress'],
    in_progress: ['reporting'],
    reporting: ['retest', 'closed'],
    retest: ['closed', 'reporting'],
    closed: [],
  };

  static canTransition(from: string, to: string): boolean {
    return (PentestEngine.TRANSITIONS[from] ?? []).includes(to);
  }

  static scoreFromCvssVector(vector: string): { valid: boolean; score: number; severity: 'low' | 'medium' | 'high' | 'critical' } {
    if (!/^CVSS:3\.[01]\/AV:[NALP]\/AC:[LH]\/PR:[NLH]\/UI:[NR]\/S:[UC]\/C:[NLH]\/I:[NLH]\/A:[NLH]$/.test(vector)) {
      return { valid: false, score: 0, severity: 'low' };
    }
    const av = vector.includes('/AV:N') ? 2.5 : vector.includes('/AV:A') ? 1.8 : 1.0;
    const ac = vector.includes('/AC:L') ? 1.0 : 0.4;
    const pr = vector.includes('/PR:N') ? 1.2 : vector.includes('/PR:L') ? 0.8 : 0.4;
    const c = vector.includes('/C:H') ? 2.0 : vector.includes('/C:L') ? 1.0 : 0;
    const i = vector.includes('/I:H') ? 2.0 : vector.includes('/I:L') ? 1.0 : 0;
    const a = vector.includes('/A:H') ? 1.5 : vector.includes('/A:L') ? 0.8 : 0;
    const raw = Math.min(10, Math.round((av + ac + pr + c + i + a) * 10) / 10);
    const severity = raw >= 9 ? 'critical' : raw >= 7 ? 'high' : raw >= 4 ? 'medium' : 'low';
    return { valid: true, score: raw, severity };
  }
}

export class AuditAnchoringService {
  constructor(private readonly db: DatabaseSync) {}

  createAnchor(actorId: string | null): {
    id: string;
    rangeFromId: number;
    rangeToId: number;
    entryCount: number;
    merkleRoot: string;
    externalRef: string;
    anchoredAt: string;
  } {
    const last = this.db
      .prepare('SELECT MAX(range_to_id) as maxId FROM audit_anchors')
      .get() as { maxId: number | null };
    const startId = (last.maxId ?? 0) + 1;
    const rows = this.db
      .prepare('SELECT id, entry_hash FROM audit_log WHERE id >= ? ORDER BY id ASC')
      .all(startId) as Array<{ id: number; entry_hash: string }>;

    if (rows.length === 0) {
      const latest = this.db
        .prepare('SELECT id, entry_hash FROM audit_log ORDER BY id DESC LIMIT 1')
        .get() as { id: number; entry_hash: string } | undefined;
      if (!latest) {
        throw new Error('No audit entries available to anchor.');
      }
      const merkleRoot = computeMerkleRoot([latest.entry_hash]);
      const id = crypto.randomUUID();
      const anchoredAt = new Date().toISOString();
      const externalRef = `SIM-TSA-ANCHOR:${anchoredAt.slice(0, 10)}:${merkleRoot.slice(0, 12)}`;
      this.db
        .prepare(
          `INSERT INTO audit_anchors (id, range_from_id, range_to_id, entry_count, merkle_root, external_ref, anchored_by, anchored_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(id, latest.id, latest.id, 1, merkleRoot, externalRef, actorId, anchoredAt);
      return { id, rangeFromId: latest.id, rangeToId: latest.id, entryCount: 1, merkleRoot, externalRef, anchoredAt };
    }

    const rangeFromId = rows[0].id;
    const rangeToId = rows[rows.length - 1].id;
    const merkleRoot = computeMerkleRoot(rows.map((r) => r.entry_hash));
    const id = crypto.randomUUID();
    const anchoredAt = new Date().toISOString();
    const externalRef = `SIM-TSA-ANCHOR:${anchoredAt.slice(0, 10)}:${merkleRoot.slice(0, 12)}`;
    this.db
      .prepare(
        `INSERT INTO audit_anchors (id, range_from_id, range_to_id, entry_count, merkle_root, external_ref, anchored_by, anchored_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, rangeFromId, rangeToId, rows.length, merkleRoot, externalRef, actorId, anchoredAt);
    return { id, rangeFromId, rangeToId, entryCount: rows.length, merkleRoot, externalRef, anchoredAt };
  }

  verifyAnchors(): { valid: boolean; checked: number; mismatches: Array<{ anchorId: string; reason: string }> } {
    const anchors = this.db
      .prepare('SELECT id, range_from_id, range_to_id, entry_count, merkle_root FROM audit_anchors ORDER BY anchored_at ASC')
      .all() as Array<{ id: string; range_from_id: number; range_to_id: number; entry_count: number; merkle_root: string }>;
    const mismatches: Array<{ anchorId: string; reason: string }> = [];
    for (const a of anchors) {
      const rows = this.db
        .prepare('SELECT id, entry_hash FROM audit_log WHERE id BETWEEN ? AND ? ORDER BY id ASC')
        .all(a.range_from_id, a.range_to_id) as Array<{ id: number; entry_hash: string }>;
      if (rows.length !== a.entry_count) {
        mismatches.push({
          anchorId: a.id,
          reason: `Expected ${a.entry_count} entries in range ${a.range_from_id}–${a.range_to_id}, found ${rows.length}.`,
        });
        continue;
      }
      const recomputed = computeMerkleRoot(rows.map((r) => r.entry_hash));
      if (recomputed !== a.merkle_root) {
        mismatches.push({
          anchorId: a.id,
          reason: `Merkle root mismatch for range ${a.range_from_id}–${a.range_to_id}.`,
        });
      }
    }
    return { valid: mismatches.length === 0, checked: anchors.length, mismatches };
  }
}

export class MetricsAndRiskService {
  constructor(private readonly db: DatabaseSync) {}

  static percentile(values: number[], p: number): number | null {
    if (values.length === 0) return null;
    const sorted = [...values].sort((a, b) => a - b);
    const idx = Math.ceil((p / 100) * sorted.length) - 1;
    return sorted[Math.max(0, Math.min(sorted.length - 1, idx))];
  }

  computeSnapshot(): {
    computedAt: string;
    isSampleData: boolean;
    sampleSizes: Record<string, number>;
    mttrMinutes: { median: number | null; p90: number | null };
    mttaMinutes: { median: number | null; p90: number | null };
    slaTriageCompliancePct: number | null;
    falsePositiveRatePct: number | null;
    pentestClosureRatePct: number | null;
    scanCoveragePct: number | null;
    riskHeatMap: Array<{ likelihood: number; impact: number; count: number }>;
    dataQualityIssues: Array<{ area: string; count: number; detail: string }>;
  } {
    const incidents = this.db
      .prepare('SELECT id, severity, status, created_at, discovery_time, triaged_at, triage_due_at, closed_at FROM incidents')
      .all() as Array<{
      id: string;
      severity: string | null;
      status: string;
      created_at: string;
      discovery_time: string;
      triaged_at: string | null;
      triage_due_at: string | null;
      closed_at: string | null;
    }>;

    const mttaVals: number[] = [];
    const mttrVals: number[] = [];
    let slaTotal = 0;
    let slaMet = 0;
    let missingTimestamps = 0;
    let impossibleDurations = 0;

    for (const inc of incidents) {
      const createdMs = new Date(inc.created_at).getTime();
      const discMs = new Date(inc.discovery_time).getTime();
      if (discMs > createdMs + 60_000) impossibleDurations++;
      if (inc.triaged_at) {
        const triMs = new Date(inc.triaged_at).getTime();
        if (triMs >= createdMs) mttaVals.push(Math.round((triMs - createdMs) / 60_000));
        else impossibleDurations++;
        if (inc.triage_due_at) {
          slaTotal++;
          if (triMs <= new Date(inc.triage_due_at).getTime()) slaMet++;
        }
      } else if (inc.status !== 'reported' && inc.status !== 'rejected') {
        missingTimestamps++;
      }
      if (inc.closed_at) {
        const closeMs = new Date(inc.closed_at).getTime();
        if (closeMs >= createdMs) mttrVals.push(Math.round((closeMs - createdMs) / 60_000));
        else impossibleDurations++;
      }
    }

    const alerts = this.db.prepare('SELECT status, is_sample FROM soc_alerts').all() as Array<{ status: string; is_sample: number }>;
    const triagedAlerts = alerts.filter((a) => ['true_positive', 'false_positive', 'benign'].includes(a.status));
    const fpAlerts = triagedAlerts.filter((a) => a.status === 'false_positive');

    const ptFindings = this.db.prepare('SELECT status FROM pentest_findings').all() as Array<{ status: string }>;
    const ptClosed = ptFindings.filter((f) => f.status === 'closed' || f.status === 'risk_accepted');

    const totalAssets = Number((this.db.prepare("SELECT COUNT(*) as c FROM secops_assets WHERE status='active'").get() as { c: number }).c);
    const scannedAssets = Number(
      (this.db.prepare('SELECT COUNT(DISTINCT asset_id) as c FROM vuln_service_observations').get() as { c: number }).c
    );

    const risks = this.db.prepare('SELECT likelihood, impact FROM risk_register').all() as Array<{ likelihood: number; impact: number }>;
    const heatMapCounts = new Map<string, number>();
    for (const r of risks) {
      const k = `${r.likelihood}:${r.impact}`;
      heatMapCounts.set(k, (heatMapCounts.get(k) ?? 0) + 1);
    }
    const riskHeatMap: Array<{ likelihood: number; impact: number; count: number }> = [];
    for (let l = 1; l <= 5; l++) {
      for (let i = 1; i <= 5; i++) {
        riskHeatMap.push({ likelihood: l, impact: i, count: heatMapCounts.get(`${l}:${i}`) ?? 0 });
      }
    }

    const dataQualityIssues: Array<{ area: string; count: number; detail: string }> = [];
    if (missingTimestamps > 0) {
      dataQualityIssues.push({
        area: 'Incidents',
        count: missingTimestamps,
        detail: 'Active incidents past triage without a recorded triage timestamp.',
      });
    }
    if (impossibleDurations > 0) {
      dataQualityIssues.push({
        area: 'Timestamps',
        count: impossibleDurations,
        detail: 'Records with clock skew or negative elapsed duration.',
      });
    }

    return {
      computedAt: new Date().toISOString(),
      isSampleData: alerts.some((a) => a.is_sample === 1) || totalAssets > 0,
      sampleSizes: {
        incidents: incidents.length,
        triagedIncidents: mttaVals.length,
        closedIncidents: mttrVals.length,
        socAlerts: alerts.length,
        pentestFindings: ptFindings.length,
        assets: totalAssets,
        risks: risks.length,
      },
      mttaMinutes: {
        median: MetricsAndRiskService.percentile(mttaVals, 50),
        p90: MetricsAndRiskService.percentile(mttaVals, 90),
      },
      mttrMinutes: {
        median: MetricsAndRiskService.percentile(mttrVals, 50),
        p90: MetricsAndRiskService.percentile(mttrVals, 90),
      },
      slaTriageCompliancePct: slaTotal > 0 ? Math.round((slaMet / slaTotal) * 100) : null,
      falsePositiveRatePct: triagedAlerts.length > 0 ? Math.round((fpAlerts.length / triagedAlerts.length) * 100) : null,
      pentestClosureRatePct: ptFindings.length > 0 ? Math.round((ptClosed.length / ptFindings.length) * 100) : null,
      scanCoveragePct: totalAssets > 0 ? Math.round((scannedAssets / totalAssets) * 100) : null,
      riskHeatMap,
      dataQualityIssues,
    };
  }
}

export { encryptField, decryptField, rotateFieldEnvelope, registerMasterKey, getActiveKeyId, type EncryptedEnvelope };
