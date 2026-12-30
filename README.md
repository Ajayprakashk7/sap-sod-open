# sap-sod-open

![sap-sod-open](assets/readme-banner.png)

[![CI](https://github.com/Ajayprakashk7/sap-sod-open/actions/workflows/ci.yml/badge.svg)](https://github.com/Ajayprakashk7/sap-sod-open/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Offline SAP segregation-of-duties (SoD) and critical-access analyzer — authorization-value-level conflicts, not T-code theatre.**

SAP GRC does this well and costs accordingly. Small SAP teams, shared-service
centres and auditors without GRC are left joining `AGR_1251` in Excel and
eyeballing transaction lists. That misses the two things that decide whether a
conflict is real:

1. **Authorization values.** Having `F110` in the menu is not payment access.
   Without `F_REGU_BUK/BUKRS` + activity, the run cannot execute. T-code-only
   "SoD" reports drown auditors in false positives.
2. **Org levels.** Vendor master in company code 2000 plus payment run in
   company code 1000 is *separated* access, not a conflict. The same pair in
   company code 1000 is the classic fictitious-vendor fraud path.

`sap-sod-open` resolves each user's **effective access** from standard exports
— user → composite role → single roles → authorization objects/fields/values,
with org levels from `AGR_1252`, validity dates and inactive roles honoured —
then evaluates a documented, editable starter ruleset of **31 SoD risks across
P2P, O2C, FI, BASIS and HR**, plus critical-access checks (SAP_ALL, user/role
admin, debug/change, `S_TABU_DIS=*`, dormant privileged users, …). Every
finding carries the full evidence chain and a concrete remediation. It never
connects to SAP and never changes access.

> **Honest limits:** the starter ruleset is a starting point, **not
> GRC-equivalent**. Validate each function against your release/customising
> (SU24 proposals, ACTVT values differ) before audit reliance, then extend the
> ruleset JSON with your own risks. Findings are access-risk evidence, not
> proof of misuse.

## Quick start (<60 seconds)

Not yet published to npm — clone and run (Node ≥ 20, zero runtime dependencies; `sap-sod-open` in Options below = `node dist/cli.js` from a clone):

```bash
git clone https://github.com/Ajayprakashk7/sap-sod-open.git
cd sap-sod-open
npm install && npm run build

# try the fictional sample
node dist/cli.js analyze examples/sample-exports --as-of 2026-12-30 --out examples --name sample-report --anonymise --fail-on never

# your exports
node dist/cli.js init my-exports        # template files + mitigations register
node dist/cli.js analyze my-exports --sid PRD --anonymise --fail-on high
```

Reports are written as Markdown + self-contained HTML + JSON, with source-file
SHA-256 hashes and row counts for audit evidence. Exit codes: `0` clean at the
`--fail-on` threshold, `1` unmitigated findings at/above it, `2` input error —
usable as an audit/change gate in CI.

## Worked example (fictional, in `examples/`)

| User | Access | Result |
|---|---|---|
| `APAY_CLERK` | Vendor master + payment run, both company code **1000** (via composite role) | **SOD-P2P-01 critical** — can create a vendor and pay it; ST03N shows both actually used |
| `APAY_EU` | Vendor master company **2000**, payment run company **1000** | **No conflict** — org-level separation is real separation |
| `TCODE_ONLY` | `XK02` + `F110` transactions, no authorization values | **No conflict** — menu access without values cannot execute |
| `FI_LEAD` | Journal post + journal release, company 1000 | SOD-FI-01, **mitigated** by an active independent-review control |
| `HR_ADMIN` | HR master (pay infotypes) + payroll run | SOD-HR-01 critical — control **expired**, so the risk re-fires |
| `SEC_ADMIN` | `SU01` user admin + `PFCG` role admin | SOD-IT-01 critical + critical-access findings |
| `BASIS_OLD` | Dialog user with `SAP_ALL`, last logon 2024 | CRIT-SAP-ALL + CRIT-DORMANT-SAP-ALL |

Sample verdict: **FAIL — 4 SoD findings, 4 critical-access findings,
5 unmitigated critical, 1 mitigated, 1 expired control.** See
[`examples/sample-report.md`](examples/sample-report.md).

## Exports needed

Export with SE16N (or SUIM where noted) to CSV/TSV/JSON. SAP header names and
friendly aliases are both accepted; delimiters (`; , | tab`), quoting, BOM and
SAP dates (`YYYYMMDD`, `DD.MM.YYYY`) are handled.

| File | Table | Columns used | Required |
|---|---|---|---|
| `usr02.csv` | USR02 | BNAME, USTYP, UFLAG, TRDAT, ERDAT, GLTGV, GLTGB, CLASS | ✅ |
| `agr_users.csv` | AGR_USERS | AGR_NAME, UNAME, FROM_DAT, TO_DAT | ✅ |
| `agr_1251.csv` | AGR_1251 | AGR_NAME, OBJECT, FIELD, LOW, HIGH, DELETED | ✅ |
| `agr_agrs.csv` | AGR_AGRS | AGR_NAME, CHILD_AGR | for composites |
| `agr_1252.csv` | AGR_1252 | AGR_NAME, VARBL, LOW, HIGH | for org levels |
| `agr_define.csv` | AGR_DEFINE | AGR_NAME, TEXT | role texts / inactive flags |
| `ust04.csv` | UST04 | BNAME, PROFILE | SAP_ALL detection |
| `ust12.csv` | UST12 | BNAME, OBJCT, AUTH, FIELD, VON, BIS | direct profiles |
| `st03n.csv` | ST03N | BNAME, TCODE, EXECUTIONS | optional usage weighting |
| `mitigations.csv` | — | RISK_ID, USER, CONTROL, OWNER, REVIEW_DATE | optional |

Missing optional exports produce explicit warnings in the report — never a
silent "clean".

## What it checks

**SoD risks (31):** vendor master × payment run, PO × goods receipt, invoice ×
payment, PO create × release, customer master × billing, pricing × credit
release, journal post × approve, bank master × payment, period close × post,
user admin × role admin, transport release × PRD import, client open × table
maintenance, debug/change × direct table maintenance, HR pay data × payroll,
payroll × bank transfer, and more. `node dist/cli.js rules` lists them all;
`--json` dumps the editable ruleset.

Each function = transactions **and** authorization object/field/value
conditions; a conflict fires only when both functions are truly usable in an
overlapping org scope (company code / plant / sales org / purchasing org …,
wildcards and ranges understood).

**Critical access:** `SAP_ALL`/`SAP_NEW` (dialog users critical), dormant or
never-used SAP_ALL, S_USER_* administration, transport import authority,
S_DEVELOP debug, `S_TABU_DIS` all tables, `S_RFCACL` wildcard, RFC execution
wildcard, firefighter-like breadth (≥8 sensitive functions), dormant users
holding critical access.

**Mitigating controls:** register a control + owner + review date per risk/user
(`*` for all users). Active controls move findings to residual "mitigated";
**expired controls re-fire** at full severity and are counted in the verdict.

**Remediation:** every finding shows the exact grant path
(`user → composite → role → OBJECT/FIELD=value`) for both sides, so you can
remove, split, or org-restrict the right role — the tool never changes SAP.

## Options

```
sap-sod-open analyze <exports-dir>
  --out <dir> --name <base>     report location/name (default ./sod-report)
  --anonymise                   pseudonymise users/roles/SID/owners
  --as-of <YYYY-MM-DD>          validity/dormancy date (default today)
  --sid <SID>                   system label
  --dormant-days <n>            dormancy threshold (default 90)
  --fail-on critical|high|medium|low|never   (default high)
  --ruleset <file.json>         your functions + risks
  --mitigations <file>          mitigating-controls register
  --config <file.json>          dormantDays, disabledChecks, severityOverrides…
  --json-only
sap-sod-open init [dir] | rules [--json] | schemas
```

Library use: `import { loadExports, analyze, STARTER_RULESET } from "sap-sod-open"`.

## Privacy & safety

Exports contain sensitive authorization data — treat them as audit evidence,
share reports with `--anonymise`, delete raw exports afterwards. The tool is
offline, needs no credentials, and makes no SAP changes. All sample data is
fictional. Not affiliated with SAP SE; SAP, S/4HANA and GRC are trademarks of
SAP SE.

## Contributing

New risks are the most valuable contribution: a function (transactions +
authorization conditions) + risk + fraud path. See
[CONTRIBUTING.md](CONTRIBUTING.md), or start with a
[good first issue](https://github.com/Ajayprakashk7/sap-sod-open/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22). Tests: `npm test` (every starter risk is
verified to fire with both functions and not fire with one).

## License

[MIT](LICENSE) © Ajay Prakash
