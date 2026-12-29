# Changelog

## 1.0.0 — 2026-12-30

- Initial release: offline SAP SoD + critical-access analyzer.
- Effective-access resolution (composite expansion, org levels from AGR_1252,
  validity dates, inactive roles, direct profiles incl. SAP_ALL).
- Starter ruleset: 31 SoD risks / 39 functions across P2P, O2C, FI, BASIS, HR —
  every function requires transaction **and** authorization object/field/values,
  with org-level-aware conflict detection.
- Critical-access checks (SAP_ALL, user/role admin, transport import, debug,
  S_TABU_DIS=*, S_RFCACL, broad firefighter-like access, dormant critical users).
- Mitigating-controls register with expiry re-firing and residual-risk reporting.
- Markdown/HTML/JSON evidence reports (source SHA-256 + row counts), heatmap,
  user ranking, anonymiser, ST03N usage weighting, audit-gate exit codes.
