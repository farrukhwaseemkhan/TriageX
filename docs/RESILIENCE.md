# Resilience, Degradation Matrix & Runbooks

| Dependency | What Stops | What Keeps Working | Recovery |
|---|---|---|---|
| Email / SMS Notifier | Outbound simulated email/SMS | Core reporting, triage, in-app notifications, audit ledger | Retry failed notifications from Notification Center |
| AI Advisory Service | Triage suggestions & chat replies | All core incident, governance, and secops workflows | Automatic graceful fallback message |
| Threat Intel Adapter | External indicator enrichment | Incident intake, SOC triage, manual investigation | Retry with cache when restored |
| Security Service Worker | New automated scan jobs | Core incident response & historical findings | Toggle kill switch off (CISO only) |
| Audit Anchoring Service | New external TSA anchor timestamps | Hash-chained local `audit_log` writes remain intact | Re-run anchor job once service recovers |

## Kill Switches & Safety Modes
- **Maintenance Read-Only (`maintenance_read_only`)**: Pauses writes while preserving reads and audit integrity.
- **Global Security Service Kill Switch (`secops_kill_switch_all`)**: Immediately cancels queued/requested service jobs; CISO-only resume.
- **Lab Mode Only (`secops_lab_mode_only = true`)**: Blocks production ranges and permits only loopback / RFC 5737 test ranges.
- **Isolated Exercise Mode (`exercise_runs`)**: Strictly separated from live incidents (`CHECK (is_exercise = 1)`), with persistent UI banner and zero real external notifications.

## Runbook Summary (Synthetic Prototype)
- **SIEM / Ingestion Outage**: Verify connector status in Administration → Connectors; queue offline reports manually; confirm backlog drains on recovery.
- **Admin Lockout**: Use fresh claim bootstrap or authorized dual-control / request-gated recovery flow; review `audit_log`.
- **Suspected Key Leak**: Register new master key version in KMS/env, run envelope re-wrap rotation (`rotateFieldEnvelope`), revoke compromised key metadata, and record post-incident review.
