# Isolated Security Worker Design (Prompt 20)

> **Legal Authorization Notice**: Active scanning and penetration testing may **only** touch assets owned by the organization or covered by written authorization. Unauthorized scanning can be a criminal offence (for example under PECA 2016). This prototype defaults to **Lab Mode Only** (`secops_lab_mode_only = true`) and executes only a **labelled `SimulatedScannerAdapter`** with no real network packets sent.

## Security Pipeline
1. Schema-validated request (`POST /api/secops/jobs`)
2. `JobRiskClassifier` refuses prohibited types (`exploit`, `brute_force`, `password_crack`, `dos`, `ddos`, `phishing`, `malware_exec`, `malware_create`)
3. `ScopeGuard` checks asset inventory, active authorization record, forbidden ranges (link-local / cloud metadata `169.254.*`), lab-mode IP allow-list, and shell metacharacter ban
4. Low & medium jobs require CISO approval with step-up verification (≤5 min) and Separation of Duties (`approved_by != requested_by`)
5. `SignedJobEnvelope` generates HMAC-SHA256 signature, unique nonce (single-use), and 5-minute expiry
6. Production deployment topology: isolated container/VM with no database service key, non-root user, dropped capabilities, argument-array execution only (never shell strings), hard CPU/memory/timeout limits, and egress restricted to approved targets.
