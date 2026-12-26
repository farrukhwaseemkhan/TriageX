# Security Metrics & Risk Methodology

> All figures shown on synthetic demo records are clearly labelled as sample data. NIST Cybersecurity Framework tags (`Govern`, `Identify`, `Protect`, `Detect`, `Respond`, `Recover`) are informational guidance only and make no claim of compliance or maturity certification.

| Metric | Formula | Source | Notes / Limits |
|---|---|---|---|
| Median & P90 MTTA | `percentile(triaged_at - created_at, 50/90)` in minutes | `incidents` | Includes explicit sample size `n`; excludes untriaged reports |
| Median & P90 MTTR | `percentile(closed_at - created_at, 50/90)` in minutes | `incidents` | Computed only on closed incidents (`n`) |
| Triage SLA Compliance | `count(triaged_at <= triage_due_at) / count(triaged with due_at) * 100` | `incidents` | Reads SLA windows from `policy_settings` |
| False-Positive Rate | `false_positive / (true_positive + false_positive + benign) * 100` | `soc_alerts` | Per-rule TP/FP counters guide rule tuning (never auto-edit) |
| Pentest Closure Rate | `(closed + risk_accepted) / total_findings * 100` | `pentest_findings` | `closed` blocked by DB trigger unless retest passed |
| Scan Coverage | `distinct scanned assets / active assets * 100` | `secops_assets`, `vuln_service_observations` | Lab-mode authorized assets only |
| Vulnerability Risk Score | `clamp(0..100, CVSS*6.5 + EPSS*15 + KEV(20) + (crit-1)*3 + facing(8) - ctrl(12))` | `vuln_findings`, `vuln_catalog` | SLA: ≥80 = 7d, ≥60 = 30d, ≥35 = 60d, else 90d |

## Data Quality Checks
`MetricsAndRiskService.computeSnapshot()` reports anomalies directly in the UI instead of hiding them:
- Active incidents past triage missing `triaged_at`.
- Records with clock skew or negative elapsed durations.

## Living Risk Register
- Likelihood (`1–5`) × Impact (`1–5`) = Inherent Score (`1–25`).
- High/Critical risk acceptance (`score >= 12`) requires `security_manager` (CISO) approval.
- Review history (`risk_reviews`) is append-only; metric snapshots (`metric_snapshots`) are immutable.
