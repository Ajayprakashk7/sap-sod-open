# SAP SoD review (sap-sod-open)

Read-only, offline segregation-of-duties and critical-access review from SAP
exports. Never connect to SAP, never request credentials, never change access.

## When to use
User asks for SoD conflicts, critical access, SAP_ALL holders, dormant
privileged users, or audit evidence for SAP authorizations without GRC.

## Steps
1. Ask for / locate an exports directory (USR02, AGR_USERS, AGR_AGRS,
   AGR_1251, AGR_1252, AGR_DEFINE, UST04, UST12; optional ST03N, mitigations).
   If missing, give the SE16N/SUIM export list from the README — do not invent data.
2. Run: `node dist/cli.js analyze <dir> --anonymise --as-of <date> --out <out>`
   (build first with `npm run build` if needed).
3. Report: verdict, unmitigated counts by severity, top users/processes,
   expired mitigating controls, and the single highest-value remediation.
4. Explain org-level nuance when present (same functions, different company
   code = not a conflict) and T-code-only non-findings.
5. State limits: starter ruleset is not GRC-equivalent; findings need human
   review with role owners before access changes; missing exports limit checks.

## Guardrails
- Anonymise before sharing reports outside the audit team.
- Never present a finding as proof of fraud — it is access risk evidence.
- Fictional data only in examples/issues.
