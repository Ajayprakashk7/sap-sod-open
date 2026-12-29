# Contributing

Thanks for helping small SAP teams get SoD analysis without a GRC licence.

## Add a SoD risk (most valuable contribution)

1. Add/extend a **function** in `src/ruleset.ts`: transactions **plus**
   authorization object/field/value conditions. T-code-only functions are
   rejected by `validateRuleset` — a transaction without usable authorization
   values is not access.
2. Add the **risk** referencing two functions, with severity, a plain-language
   fraud/error path, and remediation a BASIS/security admin can act on.
3. Tests pick new risks up automatically (every risk must fire with both
   functions granted and not fire with one). Add a fixture note in your PR
   explaining the authorization objects (SU24 proposals / release differences).
4. Run `npm test`.

## Other contributions

- New critical-access checks: `src/engine.ts` + test.
- Export-format tolerance (new header aliases, delimiters): `src/loader.ts` + test.
- Never commit real user/role/company data — fictional fixtures only.

## Rules

- Zero runtime dependencies, Node >= 20, TypeScript strict.
- No SAP connectivity, no credentials, no auto-remediation that changes SAP.
- Honest limits: if a check cannot prove something from exports, say so in the
  report instead of guessing.
