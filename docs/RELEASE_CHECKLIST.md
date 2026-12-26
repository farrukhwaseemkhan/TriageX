# AegisDesk CIMS Release Checklist

Use this checklist before every production deployment or major schema change. Record evidence links or command outputs, never passwords, tokens, or one-time codes.

## 1. Automated Verification
- [ ] `npm run lint` (`tsc --noEmit`) passes with zero errors
- [ ] Full automated test suite passes against temporary databases (`CIMS_DATA_DIR` / `CIMS_EVIDENCE_DIR`):
  ```bash
  node --import tsx --test server/__tests__/*.test.ts server/accessgovernance/__tests__/accessgovernance.test.ts server/securityoperations/__tests__/securityoperations.test.ts
  ```
- [ ] `npm run build` succeeds cleanly
- [ ] Dependency scan reviewed (`npm audit --audit-level=high`)
- [ ] Secret scan reviewed (no API keys, private keys, or real passwords in source or Git history)

## 2. Security & Auth Gates
- [ ] `NODE_ENV=production` and `ENABLE_DEMO_OUTBOX=false` (confirm `GET /api/demo/outbox` returns `404`)
- [ ] `CIMS_SESSION_SECRET` set via secret manager (32+ random bytes, never rotated unintentionally)
- [ ] `POST /api/auth/claim-admin` verified blocked when admin is already claimed; `applyToDemoUsers` disabled in production
- [ ] Production CSP verified with Google Sign-In and Google Fonts
- [ ] Authorized domains confirmed in Firebase Authentication console
- [ ] Rate limits verified behind reverse proxy (`trust proxy`)

## 3. Backup, Restore Rehearsal & Rollback
- [ ] Create consistent SQLite backup before deploy:
  ```bash
  node -e "const {DatabaseSync}=require('node:sqlite'); const db=new DatabaseSync('data/cims.db',{readOnly:true}); db.exec(\"VACUUM INTO 'data/backups/cims.db.bak.release'\"); db.close();"
  ```
- [ ] Copy `data/avatars/` and `storage/evidence/` to backup location
- [ ] Rehearse restore into a temporary folder and verify `PRAGMA integrity_check` returns `ok`, row counts match, and `/api/auth/me` + avatar download succeed
- [ ] Confirm rollback target container tag / Cloud Run revision is recorded and tested

## 4. Accessibility & Visual Checks (Manual until Playwright is added)
- [ ] Verify sign-in, dashboards, incident queue, incident detail, report modal, admin, audit, profile, and SecOps screens at `390px`, `768px`, and `1440px`
- [ ] Verify both Light and Dark themes meet WCAG 2.2 AA contrast
- [ ] Verify `prefers-reduced-motion`, `prefers-reduced-transparency`, and `prefers-contrast: more`
- [ ] Verify English LTR layout and confirm floating support widget does not cover mobile bottom navigation

## 5. Open Risks & Follow-Ups
- Local container filesystem (`data/cims.db`, `data/avatars/`, `storage/evidence/`) is **not persistent** across cloud redeploys or multiple instances until migrated (see `docs/CLOUD_DEPLOYMENT_PLAN.md`).
- Playwright end-to-end browser tests, automated axe accessibility checks, and screenshot diffing are not installed yet.
- Real SMTP email delivery (SPF/DKIM/DMARC), persistent outbox retries, and external malware scanning for uploads remain follow-ups.
- Rate limits, SSE hub connections, and background reminder timers are currently in-process (keep **1 instance** until moved to shared infrastructure).
- `GET /api/avatars/:filename` serves unguessable UUID filenames without session auth so `<img>` tags work in both HTTP local dev and iframe preview; consider short-lived signed URLs once object storage is adopted.

## 6. Sign-Off
| Role | Name | Date | Status |
| --- | --- | --- | --- |
| Engineering Lead | | | Pending |
| Security Reviewer | | | Pending |
| Operations / Admin | | | Pending |
