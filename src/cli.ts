#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { anonymiseResult } from "./anonymise.js";
import { analyze, VERSION } from "./engine.js";
import { loadExports, loadMitigations } from "./loader.js";
import { renderHtml, renderMarkdown } from "./report.js";
import { STARTER_RULESET } from "./ruleset.js";
import type { Config, Ruleset, Severity } from "./types.js";

const HELP = `sap-sod-open v${VERSION} — offline SAP SoD & critical-access analyzer

Usage:
  sap-sod-open analyze <exports-dir> [options]
  sap-sod-open init [dir]              write template export files + mitigations register
  sap-sod-open rules [--json]          print the starter ruleset
  sap-sod-open schemas                 print expected export schemas

Analyze options:
  --out <dir>            output directory (default: current directory)
  --name <base>          report base name (default: sod-report)
  --anonymise            pseudonymise users/roles/SID in reports
  --as-of <YYYY-MM-DD>   analysis date for validity/dormancy (default: today)
  --sid <SID>            system ID label for the report
  --dormant-days <n>     dormancy threshold (default: 90)
  --fail-on <level>      critical|high|medium|low|never (default: high)
  --ruleset <file>       custom ruleset JSON (functions + risks)
  --mitigations <file>   mitigating-controls register CSV/JSON
  --config <file>        config JSON (dormantDays, failOn, disabledChecks, severityOverrides)
  --json-only            write only the JSON report

Exit codes: 0 = no unmitigated findings at/above --fail-on · 1 = findings at/above threshold · 2 = input/usage error
Never connects to SAP. Starter ruleset is not SAP GRC-equivalent.`;

function argValue(args: string[], flag: string): string | null {
  const i = args.indexOf(flag);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : null;
}

const SCHEMAS = `Expected exports (CSV/TSV/JSON, SAP header names or friendly aliases):
  usr02.csv       BNAME, USTYP, UFLAG, TRDAT (last logon), ERDAT, GLTGV, GLTGB, CLASS
  agr_users.csv   AGR_NAME, UNAME, FROM_DAT, TO_DAT
  agr_agrs.csv    AGR_NAME (composite), CHILD_AGR (single role)
  agr_1251.csv    AGR_NAME, OBJECT, FIELD, LOW, HIGH, DELETED
  agr_1252.csv    AGR_NAME, VARBL (e.g. $BUKRS), LOW, HIGH
  agr_define.csv  AGR_NAME, TEXT
  ust04.csv       BNAME, PROFILE          (direct profiles — SAP_ALL detection)
  ust12.csv       BNAME, OBJCT, AUTH, FIELD, VON, BIS   (direct authorization values)
  st03n.csv       BNAME, TCODE, EXECUTIONS            (optional usage weighting)
  mitigations.csv RISK_ID, USER, CONTROL, OWNER, REVIEW_DATE   (optional)
Required: usr02, agr_users, agr_1251. Export via SE16N/SUIM — see README.`;

const TEMPLATES: Record<string, string> = {
  "usr02.csv": "BNAME,USTYP,UFLAG,TRDAT,ERDAT,GLTGV,GLTGB,CLASS\nEXAMPLE_USER,A,0,20261201,20240115,,,FINANCE\n",
  "agr_users.csv": "AGR_NAME,UNAME,FROM_DAT,TO_DAT\nZ_EXAMPLE_ROLE,EXAMPLE_USER,20240101,99991231\n",
  "agr_agrs.csv": "AGR_NAME,CHILD_AGR\nZ_EXAMPLE_COMPOSITE,Z_EXAMPLE_ROLE\n",
  "agr_1251.csv": "AGR_NAME,OBJECT,FIELD,LOW,HIGH,DELETED\nZ_EXAMPLE_ROLE,S_TCODE,TCD,FB50,,\nZ_EXAMPLE_ROLE,F_BKPF_BUK,BUKRS,1000,,\nZ_EXAMPLE_ROLE,F_BKPF_BUK,ACTVT,01,,\n",
  "agr_1252.csv": "AGR_NAME,VARBL,LOW,HIGH\nZ_EXAMPLE_ROLE,$BUKRS,1000,\n",
  "agr_define.csv": "AGR_NAME,TEXT\nZ_EXAMPLE_ROLE,Example role\n",
  "ust04.csv": "BNAME,PROFILE\n",
  "ust12.csv": "BNAME,OBJCT,AUTH,FIELD,VON,BIS\n",
  "mitigations.csv": "RISK_ID,USER,CONTROL,OWNER,REVIEW_DATE\nSOD-P2P-01,EXAMPLE_USER,Independent payment-proposal review before F110 release,AP_LEAD,2027-06-30\n",
};

function main(argv: string[]): number {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === "--help" || cmd === "-h") { console.log(HELP); return 0; }
  if (cmd === "--version" || cmd === "-v") { console.log(VERSION); return 0; }
  if (cmd === "schemas") { console.log(SCHEMAS); return 0; }
  if (cmd === "rules") {
    if (rest.includes("--json")) { console.log(JSON.stringify(STARTER_RULESET, null, 2)); return 0; }
    console.log(`${STARTER_RULESET.name} v${STARTER_RULESET.version}\n${STARTER_RULESET.note}\n`);
    for (const risk of STARTER_RULESET.risks) console.log(`${risk.id} [${risk.severity}] ${risk.name} (${risk.functionA} × ${risk.functionB})`);
    return 0;
  }
  if (cmd === "init") {
    const dir = rest[0] ?? "sap-sod-exports";
    mkdirSync(dir, { recursive: true });
    for (const [name, content] of Object.entries(TEMPLATES)) {
      const path = join(dir, name);
      if (existsSync(path)) { console.log(`skip (exists): ${path}`); continue; }
      writeFileSync(path, content); console.log(`wrote ${path}`);
    }
    console.log("\nReplace templates with SE16N/SUIM exports (see README), then: sap-sod-open analyze " + dir);
    return 0;
  }
  if (cmd === "analyze") {
    const dir = rest.find((a) => !a.startsWith("--"));
    if (!dir) { console.error("analyze needs an exports directory\n\n" + HELP); return 2; }
    try {
      const cfg: Partial<Config> = {};
      const configPath = argValue(rest, "--config");
      if (configPath) Object.assign(cfg, JSON.parse(readFileSync(configPath, "utf8")) as Partial<Config>);
      const asOf = argValue(rest, "--as-of"); if (asOf) cfg.asOf = asOf;
      const sid = argValue(rest, "--sid"); if (sid) cfg.sid = sid;
      const dormant = argValue(rest, "--dormant-days"); if (dormant) cfg.dormantDays = Number(dormant);
      const failOn = argValue(rest, "--fail-on"); if (failOn) cfg.failOn = failOn as Severity | "never";
      cfg.anonymise = rest.includes("--anonymise") || cfg.anonymise === true;
      let ruleset: Ruleset = STARTER_RULESET;
      const rulesetPath = argValue(rest, "--ruleset");
      if (rulesetPath) ruleset = JSON.parse(readFileSync(rulesetPath, "utf8")) as Ruleset;
      const data = loadExports(dir);
      const mitigations = loadMitigations(argValue(rest, "--mitigations"), dir);
      let result = analyze(data, ruleset, mitigations, cfg);
      if (cfg.anonymise) result = anonymiseResult(result);
      const outDir = argValue(rest, "--out") ?? ".";
      const base = argValue(rest, "--name") ?? "sod-report";
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, `${base}.json`), JSON.stringify(result, null, 2) + "\n");
      if (!rest.includes("--json-only")) {
        writeFileSync(join(outDir, `${base}.md`), renderMarkdown(result));
        writeFileSync(join(outDir, `${base}.html`), renderHtml(result));
      }
      const s = result.summary;
      console.log(`Verdict: ${s.verdict}`);
      console.log(`Users ${s.usersAnalysed} · SoD ${s.sodFindings} · Critical access ${s.criticalFindings} · Unmitigated C/H/M/L ${s.unmitigated.critical}/${s.unmitigated.high}/${s.unmitigated.medium}/${s.unmitigated.low} · Mitigated ${s.mitigated}`);
      console.log(`Reports: ${join(outDir, base)}.{md,html,json}`);
      return result.exitCode;
    } catch (err) {
      console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
      return 2;
    }
  }
  console.error(`Unknown command: ${cmd}\n\n${HELP}`);
  return 2;
}
process.exitCode = main(process.argv.slice(2));
