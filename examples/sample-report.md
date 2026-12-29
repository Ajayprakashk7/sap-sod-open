# SAP SoD & Critical-Access Report — sap-sod-open

**Verdict: FAIL — unmitigated critical conflicts/critical access**

- As of: 2026-12-30 · Ruleset: sap-sod-open starter ruleset v1.0.0 (31 risks, 39 functions)
- Users analysed: 8 · Users with findings: 5
- SoD findings: 4 · Critical-access findings: 4
- Unmitigated: 5 critical, 2 high, 0 medium, 0 low · Mitigated: 1 · Expired controls: 1

> Starter ruleset — not SAP GRC-equivalent. Validate functions against your release/customising before audit reliance. Analysis is offline from exports; no SAP system was connected.

## Risk heatmap by process (unmitigated)

| Process | Critical | High | Medium | Low | Total |
|---|---:|---:|---:|---:|---:|
| BASIS | 3 | 2 | 0 | 0 | 5 |
| HR | 1 | 0 | 0 | 0 | 1 |
| P2P | 1 | 0 | 0 | 0 | 1 |
| FI | 0 | 0 | 0 | 0 | 0 |

## Users with most findings

| User | Findings | Worst severity | Processes |
|---|---:|---|---|
| USER-002 | 3 | critical | BASIS |
| USER-001 | 2 | critical | BASIS |
| USER-003 | 1 | critical | FI |
| USER-004 | 1 | critical | HR |
| USER-005 | 1 | critical | P2P |

## Findings

### CRIT-DORMANT-SAP-ALL — Dormant/never-used SAP_ALL user

- **User:** USER-001 (dialog) · **Severity:** critical · **Residual:** critical · **Process:** BASIS
- **Org scope:** global
- **Why it matters:** SAP_ALL user has not logged on for 1090 days (threshold 90). Forgotten all-powerful users are prime takeover targets.
- **Evidence chain:**
  - Critical access: last logon 2024-01-05 — `USER-001 → profile:SAP_ALL`
- **Remediation:** Lock and validity-end the user today; investigate ownership before any reactivation.

### CRIT-SAP-ALL — SAP_ALL profile (dialog user)

- **User:** USER-001 (dialog) · **Severity:** critical · **Residual:** critical · **Process:** BASIS
- **Org scope:** global
- **Why it matters:** SAP_ALL grants effectively every authorization, so this user holds every SoD conflict in the ruleset by construction (not enumerated individually). In production it belongs only to a locked emergency user with logged, approved use.
- **Evidence chain:**
  - Critical access: direct profile assignment (UST04) — `USER-001 → profile:SAP_ALL`
- **Remediation:** Remove SAP_ALL; replace with a scoped emergency (firefighter) role, lock the user, and log every session.

### SOD-IT-01 — User admin + role admin

- **User:** USER-002 (dialog) · **Severity:** critical · **Residual:** critical · **Process:** BASIS
- **Org scope:** CLASS=*; ACT_GROUP=*
- **Why it matters:** Can create a user and grant it any role — full self-service privilege escalation.
- **Usage:** ST03N: USER_ADMIN shows no executions in the usage export — dormant side, candidate for removal.
- **Evidence chain:**
  - Administer users: transaction access (SU01/SU10) — `USER-002 → ROLE-001 → S_TCODE/TCD=SU01`
  - Administer users: S_USER_GRP/ACTVT in [01, 02] — `USER-002 → ROLE-001 → S_USER_GRP/ACTVT=02`
  - Administer users: S_USER_GRP/CLASS in [*] — `USER-002 → ROLE-001 → S_USER_GRP/CLASS=*`
  - Administer roles/profiles: transaction access (PFCG) — `USER-002 → ROLE-002 → S_TCODE/TCD=PFCG`
  - Administer roles/profiles: S_USER_AGR/ACTVT in [01, 02] — `USER-002 → ROLE-002 → S_USER_AGR/ACTVT=02`
  - Administer roles/profiles: S_USER_AGR/ACT_GROUP in [*] — `USER-002 → ROLE-002 → S_USER_AGR/ACT_GROUP=*`
- **Remediation:** SU01 and PFCG must be different administrators; review both change documents.

### SOD-FI-01 — Journal post + journal approve

- **User:** USER-003 (dialog) · **Severity:** critical · **Residual:** mitigated · **Process:** FI
- **Org scope:** BUKRS=1000 ∩ BUKRS=1000
- **Why it matters:** Can post and release own journal entries, defeating four-eyes in the GL.
- **Usage:** ST03N: JOURNAL_APPROVE shows no executions in the usage export — dormant side, candidate for removal.
- **Mitigating control (active):** Monthly independent journal review by Financial Controller with sample re-performance — owner OWNER-XXX, review 2027-06-30
- **Evidence chain:**
  - Post journal entry: transaction access (FB50/FB01/F-02) — `USER-003 → ROLE-003 → S_TCODE/TCD=FB50`
  - Post journal entry: F_BKPF_BUK/BUKRS in [*] — `USER-003 → ROLE-003 → F_BKPF_BUK/BUKRS=1000 (org level $BUKRS=1000 from AGR_1252)`
  - Post journal entry: F_BKPF_BUK/ACTVT in [01] — `USER-003 → ROLE-003 → F_BKPF_BUK/ACTVT=01`
  - Release parked journal documents: transaction access (FBV0/FBV2) — `USER-003 → ROLE-004 → S_TCODE/TCD=FBV0`
  - Release parked journal documents: F_BKPF_BUK/BUKRS in [*] — `USER-003 → ROLE-003 → F_BKPF_BUK/BUKRS=1000 (org level $BUKRS=1000 from AGR_1252)`
  - Release parked journal documents: F_BKPF_BUK/ACTVT in [43, 02] — `USER-003 → ROLE-004 → F_BKPF_BUK/ACTVT=43`
- **Remediation:** Parked-document release (FBV0) must exclude users who can post in the same company code.

### SOD-HR-01 — HR master (pay data) + payroll run

- **User:** USER-004 (dialog) · **Severity:** critical · **Residual:** critical · **Process:** HR
- **Org scope:** INFTY=0008; ABKRS=01
- **Why it matters:** Can change salary/bank infotypes and run payroll — ghost-employee / pay diversion path.
- **Usage:** ST03N: HR_MASTER shows no executions in the usage export — dormant side, candidate for removal.
- **Mitigating control (expired):** Payroll results reviewed by HR manager before bank file release — owner OWNER-XXX, review 2026-01-31 — EXPIRED, risk re-fired
- **Evidence chain:**
  - Maintain HR master data: transaction access (PA30/PA40) — `USER-004 → ROLE-005 → S_TCODE/TCD=PA30`
  - Maintain HR master data: P_ORGIN/INFTY in [0008, 0001, *] — `USER-004 → ROLE-005 → P_ORGIN/INFTY=0008`
  - Maintain HR master data: P_ORGIN/AUTHC in [W, E, *] — `USER-004 → ROLE-005 → P_ORGIN/AUTHC=W`
  - Run payroll: transaction access (PC00_M99_CALC/PC00_M10_CALC) — `USER-004 → ROLE-006 → S_TCODE/TCD=PC00_M99_CALC`
  - Run payroll: P_PYEVRUN/ACTVT in [01] — `USER-004 → ROLE-006 → P_PYEVRUN/ACTVT=01`
  - Run payroll: P_PYEVRUN/ABKRS in [*] — `USER-004 → ROLE-006 → P_PYEVRUN/ABKRS=01`
- **Remediation:** PA30 pay-relevant infotypes and payroll execution must be different people.

### SOD-P2P-01 — Vendor master + payment run

- **User:** USER-005 (dialog) · **Severity:** critical · **Residual:** critical · **Process:** P2P
- **Org scope:** BUKRS=1000 ∩ BUKRS=1000
- **Why it matters:** Can create/change a vendor (incl. bank details) and pay it — classic fictitious-vendor fraud path.
- **Usage:** ST03N: both functions actually used (VENDOR_MASTER 143 executions, PAYMENT_RUN 52) — active conflict, prioritise.
- **Evidence chain:**
  - Maintain vendor master: transaction access (XK01/XK02/MK01/MK02/BP) — `USER-005 → ROLE-007 (composite) → ROLE-008 → S_TCODE/TCD=XK02`
  - Maintain vendor master: F_LFA1_GEN/ACTVT in [01, 02] — `USER-005 → ROLE-007 (composite) → ROLE-008 → F_LFA1_GEN/ACTVT=02`
  - Maintain vendor master: F_LFA1_BUK/BUKRS in [*] — `USER-005 → ROLE-007 (composite) → ROLE-008 → F_LFA1_BUK/BUKRS=1000 (org level $BUKRS=1000 from AGR_1252)`
  - Maintain vendor master: F_LFA1_BUK/ACTVT in [01, 02] — `USER-005 → ROLE-007 (composite) → ROLE-008 → F_LFA1_BUK/ACTVT=02`
  - Execute payment run: transaction access (F110) — `USER-005 → ROLE-007 (composite) → ROLE-009 → S_TCODE/TCD=F110`
  - Execute payment run: F_REGU_BUK/BUKRS in [*] — `USER-005 → ROLE-007 (composite) → ROLE-009 → F_REGU_BUK/BUKRS=1000 (wildcard narrowed by org level $BUKRS=1000)`
  - Execute payment run: F_REGU_BUK/ACTVT in [01, 02] — `USER-005 → ROLE-007 (composite) → ROLE-009 → F_REGU_BUK/ACTVT=01`
- **Remediation:** Split vendor-master maintenance from F110 execution; if unavoidable, restrict one function to a different company code and add independent payment-proposal review.

### CRIT-ROLE-ADMIN — Role administration (S_USER_AGR)

- **User:** USER-002 (dialog) · **Severity:** high · **Residual:** high · **Process:** BASIS
- **Org scope:** global
- **Why it matters:** S_USER_AGR/ACTVT grants role administration (s_user_agr) outside a SoD pair — critical access in its own right.
- **Evidence chain:**
  - Critical access: S_USER_AGR/ACTVT — `USER-002 → ROLE-002 → S_USER_AGR/ACTVT=02`
- **Remediation:** Restrict PFCG to role builders who cannot assign users or import to PRD.

### CRIT-USER-ADMIN — User administration (S_USER_GRP/PRO/AUT)

- **User:** USER-002 (dialog) · **Severity:** high · **Residual:** high · **Process:** BASIS
- **Org scope:** global
- **Why it matters:** S_USER_GRP/ACTVT grants user administration (s_user_grp/pro/aut) outside a SoD pair — critical access in its own right.
- **Evidence chain:**
  - Critical access: S_USER_GRP/ACTVT — `USER-002 → ROLE-001 → S_USER_GRP/ACTVT=02`
- **Remediation:** Restrict SU01 to user admins who cannot maintain roles (see SOD-IT-01).

## Evidence sources

| Table | File | Rows | SHA-256 |
|---|---|---:|---|
| USR02 | usr02.csv | 8 | `da29808319214bd3…` |
| AGR_USERS | agr_users.csv | 11 | `859a483e65a90e67…` |
| AGR_AGRS | agr_agrs.csv | 2 | `80d584c0c0c21fac…` |
| AGR_1251 | agr_1251.csv | 33 | `359e452a0cfc8cf0…` |
| AGR_1252 | agr_1252.csv | 5 | `87e14d6098dce499…` |
| AGR_DEFINE | agr_define.csv | 11 | `10da318986b15d7e…` |
| UST04 | ust04.csv | 1 | `d0412809237477eb…` |
| UST12 | ust12.csv | 0 | `18612f6a2b96aaef…` |
| ST03N | st03n.csv | 6 | `39f64e3156dd9500…` |

Generated by sap-sod-open v1.0.0. Offline analysis only — findings require human review before access changes.
