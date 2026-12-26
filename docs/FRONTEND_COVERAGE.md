# Front-End Coverage & Wiring Matrix

| Area | Route / Tab | Component | Allowed Roles | States Implemented |
|---|---|---|---|---|
| Overview & Dashboards | `dashboard` | `RoleDashboards.tsx` | All authenticated | Populated, Empty, Sample label |
| Incident Queue & Detail | `incidents` | `IncidentQueueView.tsx`, `IncidentDetailView.tsx` | Non-pure SysAdmin/Exec | Search, Filter, Detail, Step-up |
| Security Operations Hub | `secops` | `SecurityOpsHubView.tsx` | Analyst, CISO, IR, IT Admin, Auditor, Exec, SysAdmin (scoped sub-tabs) | Loading skeleton, Empty SVG, Error+Retry, Notice |
| Role Requests & Dual Control | `request_role`, `access_inbox`, `governance`, `access_audit` | `src/components/accessgovernance/*` | Role-scoped per SoD | Stepper, Filters, Print Disclaimer |
| Audit & Exports | `audit` | `AuditReportsView.tsx` | Auditor, CISO, Exec, Analyst | Hash verification, Step-up CSV |
| Administration & PW Requests | `admin` | `AdminConsoleView.tsx` | SysAdmin, IT Admin | Pending PW requests, Policies, Connectors |
| Profile, Privacy & Motion | `profile` | `ProfilePrivacyCenter.tsx` | All authenticated | Password, Request PW change, MFA, Motion level |
| Command Palette & Shortcuts | `Ctrl/Cmd+K`, `?` | `CommandPalette.tsx` | All authenticated (role-scoped search) | Loading, Empty, Keyboard nav |
| Language / RTL | Top bar switch | `src/lib/i18n.ts` | All authenticated | EN (`ltr`) & UR (`rtl`) + `.ltr-iso` IDs |
| Mobile Quick Nav | Bottom tab bar | `src/App.tsx` | All authenticated (<768px) | ≥44px touch targets, safe-area padding |

## Honest Scope Notes (Not Built / Adapted)
- Real physical network scanning (Nmap binary execution), external TSA RFC 3161 signing, Cloudinary avatar signed uploads, and browser service-worker offline caching are **simulated or deferred** in this SQLite/Express/React prototype.
- Visual screenshots / Playwright browser runs and Lighthouse scores were not executed in this headless tool turn; unit tests, TypeScript check (`tsc --noEmit`), Vite production build, and live API smoke checks are verified.
