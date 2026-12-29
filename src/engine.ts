import { chainOf, grantMatches, resolveEffectiveAccess, tcodeGrants, valuesOverlap } from "./access.js";
import { validateRuleset } from "./ruleset.js";
import type {
  AnalysisResult, Config, EffectiveAccess, EvidenceStep, ExportData, Finding, Grant,
  Mitigation, Ruleset, Severity, SodFunction,
} from "./types.js";
import { SEVERITY_ORDER } from "./types.js";

export const VERSION = "1.0.0";
export const DEFAULT_CONFIG: Config = {
  asOf: new Date().toISOString().slice(0, 10), dormantDays: 90, failOn: "high",
  anonymise: false, sid: "", disabledChecks: [], severityOverrides: {},
};

interface FunctionHit { fn: SodFunction; evidence: EvidenceStep[]; orgValues: { low: string; high: string }[]; orgLabel: string }

export function evaluateFunction(access: EffectiveAccess, fn: SodFunction): FunctionHit | null {
  const tc = tcodeGrants(access, fn.transactions);
  if (tc.length === 0) return null;
  const evidence: EvidenceStep[] = [{
    functionId: fn.id, functionName: fn.name,
    detail: `transaction access (${fn.transactions.join("/")})`,
    chain: chainOf(tc[0]),
  }];
  const orgValues: { low: string; high: string }[] = [];
  for (const cond of fn.conditions) {
    const grants = grantMatches(access, cond.object, cond.field, cond.values);
    if (grants.length === 0) return null; // T-code alone is not usable access
    evidence.push({
      functionId: fn.id, functionName: fn.name,
      detail: `${cond.object}/${cond.field} in [${cond.values.join(", ")}]`,
      chain: chainOf(grants[0]),
    });
    if (fn.orgField && cond.field === fn.orgField) {
      for (const g of grants) orgValues.push({ low: g.low, high: g.high });
    }
  }
  if (fn.orgField && orgValues.length === 0) orgValues.push({ low: "*", high: "" });
  const orgLabel = fn.orgField
    ? `${fn.orgField}=${[...new Set(orgValues.map((v) => (v.high ? `${v.low}..${v.high}` : v.low)))].join(",")}`
    : "global (no org restriction)";
  return { fn, evidence, orgValues, orgLabel };
}

function orgOverlap(a: FunctionHit, b: FunctionHit): boolean {
  if (!a.fn.orgField || !b.fn.orgField) return true;
  if (a.fn.orgField !== b.fn.orgField) return true; // different dimensions cannot prove separation
  return a.orgValues.some((x) => b.orgValues.some((y) => valuesOverlap(x.low, x.high, y.low, y.high)));
}

function daysBetween(fromIso: string, toIso: string): number {
  return Math.round((Date.parse(toIso) - Date.parse(fromIso)) / 86400000);
}
function userTypeLabel(t: string): string {
  return ({ A: "dialog", B: "system", C: "communication", S: "service", L: "reference" } as Record<string, string>)[t] ?? t;
}

export function analyze(data: ExportData, ruleset: Ruleset, mitigations: Mitigation[], cfgIn: Partial<Config> = {}): AnalysisResult {
  const cfg: Config = { ...DEFAULT_CONFIG, ...cfgIn };
  const errors = validateRuleset(ruleset);
  if (errors.length) throw new Error("Invalid ruleset: " + errors.join("; "));
  const accessByUser = resolveEffectiveAccess(data, cfg.asOf);
  const fnById = new Map(ruleset.functions.map((f) => [f.id, f]));
  const usageByUser = new Map<string, Map<string, number>>();
  for (const u of data.usage) {
    const m = usageByUser.get(u.user) ?? new Map(); m.set(u.tcode, (m.get(u.tcode) ?? 0) + u.executions); usageByUser.set(u.user, m);
  }
  const findings: Finding[] = [];
  const sev = (id: string, base: Severity): Severity => cfg.severityOverrides[id] ?? base;
  const disabled = new Set(cfg.disabledChecks);

  for (const user of data.users) {
    const access = accessByUser.get(user.user);
    if (!access) continue;
    const hits = new Map<string, FunctionHit>();
    for (const fn of ruleset.functions) {
      const hit = evaluateFunction(access, fn);
      if (hit) hits.set(fn.id, hit);
    }
    // ---- SoD risks ----
    // SAP_ALL implies every conflict; enumerating all risks adds noise, not signal.
    // The CRIT-SAP-ALL finding states this explicitly instead.
    const hasSapAllEarly = access.profiles.some((p) => p === "SAP_ALL" || p === "SAP_NEW");
    for (const risk of hasSapAllEarly ? [] : ruleset.risks) {
      if (disabled.has(risk.id)) continue;
      const a = hits.get(risk.functionA), b = hits.get(risk.functionB);
      if (!a || !b) continue;
      if (!orgOverlap(a, b)) continue; // separated by org level — not a conflict
      let usageNote: string | undefined;
      if (data.usage.length) {
        const used = (fn: SodFunction) => fn.transactions.reduce((s, t) => s + (usageByUser.get(user.user)?.get(t) ?? 0), 0);
        const ua = used(a.fn), ub = used(b.fn);
        usageNote = ua > 0 && ub > 0
          ? `ST03N: both functions actually used (${a.fn.id} ${ua} executions, ${b.fn.id} ${ub}) — active conflict, prioritise.`
          : `ST03N: ${ua === 0 ? a.fn.id : b.fn.id} shows no executions in the usage export — dormant side, candidate for removal.`;
      }
      findings.push({
        id: risk.id, kind: "sod", name: risk.name, process: risk.process,
        severity: sev(risk.id, risk.severity), user: user.user, userType: userTypeLabel(user.type),
        description: risk.description,
        orgScope: a.fn.orgField && a.fn.orgField === b.fn.orgField ? `${a.orgLabel} ∩ ${b.orgLabel}` : `${a.orgLabel}; ${b.orgLabel}`,
        evidence: [...a.evidence, ...b.evidence], remediation: risk.remediation, usageNote,
        residualSeverity: sev(risk.id, risk.severity),
      });
    }
    // ---- Critical access ----
    const addCritical = (id: string, name: string, severity: Severity, description: string,
      evidence: EvidenceStep[], remediation: string, process = "BASIS") => {
      if (disabled.has(id)) return;
      findings.push({
        id, kind: "critical", name, process, severity: sev(id, severity), user: user.user,
        userType: userTypeLabel(user.type), description, orgScope: "global", evidence, remediation,
        residualSeverity: sev(id, severity),
      });
    };
    const ev = (detail: string, g: Grant): EvidenceStep => ({ functionId: "CRITICAL", functionName: "Critical access", detail, chain: chainOf(g) });
    const hasSapAll = access.profiles.some((p) => p === "SAP_ALL" || p === "SAP_NEW");
    const dormantDays = user.lastLogon ? daysBetween(user.lastLogon, cfg.asOf) : null;
    const dormant = dormantDays === null || dormantDays > cfg.dormantDays;
    if (hasSapAll) {
      addCritical("CRIT-SAP-ALL", `SAP_ALL profile (${userTypeLabel(user.type)} user)`, user.type === "A" ? "critical" : "high",
        "SAP_ALL grants effectively every authorization, so this user holds every SoD conflict in the ruleset by construction (not enumerated individually). In production it belongs only to a locked emergency user with logged, approved use.",
        [{ functionId: "CRITICAL", functionName: "Critical access", detail: "direct profile assignment (UST04)", chain: `${user.user} → profile:${access.profiles.filter((p) => p.startsWith("SAP_")).join(",")}` }],
        "Remove SAP_ALL; replace with a scoped emergency (firefighter) role, lock the user, and log every session.");
      if (dormant) {
        addCritical("CRIT-DORMANT-SAP-ALL", "Dormant/never-used SAP_ALL user", "critical",
          user.lastLogon ? `SAP_ALL user has not logged on for ${dormantDays} days (threshold ${cfg.dormantDays}). Forgotten all-powerful users are prime takeover targets.`
            : "SAP_ALL user has never logged on. Forgotten all-powerful users are prime takeover targets.",
          [{ functionId: "CRITICAL", functionName: "Critical access", detail: `last logon ${user.lastLogon ?? "never"}`, chain: `${user.user} → profile:SAP_ALL` }],
          "Lock and validity-end the user today; investigate ownership before any reactivation.");
      }
    }
    const critChecks: [string, string, Severity, string, string, string[], string][] = [
      ["CRIT-USER-ADMIN", "User administration (S_USER_GRP/PRO/AUT)", "high", "S_USER_GRP", "ACTVT", ["01", "02"], "Restrict SU01 to user admins who cannot maintain roles (see SOD-IT-01)."],
      ["CRIT-ROLE-ADMIN", "Role administration (S_USER_AGR)", "high", "S_USER_AGR", "ACTVT", ["01", "02"], "Restrict PFCG to role builders who cannot assign users or import to PRD."],
      ["CRIT-TRANSPORT-IMPORT", "Transport import authority", "high", "S_CTS_ADMI", "CTS_ADMFCT", ["IMPA", "IMPS", "TADM", "*"], "STMS import in PRD belongs to BASIS release management only."],
      ["CRIT-DEBUG", "Debug/change authority (S_DEVELOP)", "critical", "S_DEVELOP", "OBJTYPE", ["DEBUG", "*"], "Remove debug-change from PRD dialog users; emergency access only, with logging."],
      ["CRIT-TABLE-ALL", "Direct maintenance of all tables (S_TABU_DIS=*)", "critical", "S_TABU_DIS", "DICBERCLS", ["*"], "Restrict DICBERCLS to named authorization groups; never * in PRD."],
      ["CRIT-RFCACL", "Trusted RFC wildcard (S_RFCACL)", "high", "S_RFCACL", "RFC_SYSID", ["*"], "Restrict S_RFCACL to named trusted systems/clients; wildcard defeats RFC trust boundaries."],
      ["CRIT-RFC-ALL", "RFC execution wildcard (S_RFC RFC_NAME=*)", "medium", "S_RFC", "RFC_NAME", ["*"], "Restrict RFC_NAME to required function groups."],
    ];
    let hasCriticalAccess = hasSapAll;
    for (const [id, name, severity, object, field, values, remediation] of critChecks) {
      // S_CTS_ADMI field name varies by release; accept any field for that object
      const grants = object === "S_CTS_ADMI"
        ? access.grants.filter((g) => g.object === object && values.some((v) => v === "*" ? g.low !== "" : g.low.toUpperCase() === v || g.low === "*"))
        : grantMatches(access, object, field, values).filter((g) => !(object === "S_TABU_DIS" && g.low !== "*"));
      if (grants.length && !hasSapAll) {
        hasCriticalAccess = true;
        addCritical(id, name, severity, `${object}/${field} grants ${name.toLowerCase()} outside a SoD pair — critical access in its own right.`,
          [ev(`${object}/${field}`, grants[0])], remediation);
      } else if (grants.length) hasCriticalAccess = true;
    }
    // Firefighter-like breadth: many starter functions in one user
    if (!hasSapAll && hits.size >= 8) {
      addCritical("CRIT-BROAD-ACCESS", `Firefighter-like broad access (${hits.size} sensitive functions)`, "high",
        `User can execute ${hits.size} sensitive starter functions across processes (${[...new Set([...hits.values()].map((h) => h.fn.process))].join(", ")}). Breadth like this should be time-boxed emergency access, not standing access.`,
        [...hits.values()].slice(0, 6).map((h) => h.evidence[0]),
        "Convert standing broad access to a checked-out emergency role with session logging and expiry.");
    }
    if (hasCriticalAccess && dormant && !hasSapAll) {
      addCritical("CRIT-DORMANT-CRITICAL", "Dormant user with critical access", "high",
        user.lastLogon ? `Critical access held by a user inactive for ${dormantDays} days (threshold ${cfg.dormantDays}).`
          : "Critical access held by a user who has never logged on.",
        [{ functionId: "CRITICAL", functionName: "Critical access", detail: `last logon ${user.lastLogon ?? "never"}`, chain: `${user.user} → roles: ${access.roles.slice(0, 5).join(", ") || access.profiles.join(", ")}` }],
        "Lock/validity-end or remove critical roles until the owner re-justifies access.");
    }
    if (hasCriticalAccess && user.locked && /^(0|)$/.test(user.locked.trim()) === false && Number(user.locked) > 0) {
      // locked critical users are lower risk; note via warning only once per user in report summary is enough
    }
  }

  // ---- Mitigating controls ----
  let expiredControls = 0;
  for (const finding of findings) {
    const match = mitigations.find((m) => m.riskId === finding.id && (m.user === "*" || m.user === finding.user));
    if (!match) continue;
    const expired = match.reviewDate !== null && match.reviewDate < cfg.asOf;
    finding.mitigation = { control: match.control, owner: match.owner, reviewDate: match.reviewDate, status: expired ? "expired" : "active" };
    if (expired) { expiredControls++; finding.residualSeverity = finding.severity; }
    else finding.residualSeverity = "mitigated";
  }

  findings.sort((x, y) =>
    SEVERITY_ORDER[y.severity] - SEVERITY_ORDER[x.severity] || x.process.localeCompare(y.process) || x.user.localeCompare(y.user) || x.id.localeCompare(y.id));

  const unmitigated: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const fnd of findings) if (fnd.residualSeverity !== "mitigated") unmitigated[fnd.residualSeverity as Severity]++;
  const heat = new Map<string, { process: string; critical: number; high: number; medium: number; low: number; total: number }>();
  for (const fnd of findings) {
    const row = heat.get(fnd.process) ?? { process: fnd.process, critical: 0, high: 0, medium: 0, low: 0, total: 0 };
    if (fnd.residualSeverity !== "mitigated") { row[fnd.residualSeverity as Severity]++; row.total++; }
    heat.set(fnd.process, row);
  }
  const perUser = new Map<string, Finding[]>();
  for (const fnd of findings) { const arr = perUser.get(fnd.user) ?? []; arr.push(fnd); perUser.set(fnd.user, arr); }
  const userRanking = [...perUser.entries()].map(([user, fs]) => ({
    user, findings: fs.length,
    worst: fs.reduce<Severity>((w, x) => (SEVERITY_ORDER[x.severity] > SEVERITY_ORDER[w] ? x.severity : w), "low"),
    processes: [...new Set(fs.map((x) => x.process))],
  })).sort((a, b) => b.findings - a.findings).slice(0, 25);

  const fail = cfg.failOn !== "never" &&
    (Object.keys(unmitigated) as Severity[]).some((s) => SEVERITY_ORDER[s] >= SEVERITY_ORDER[cfg.failOn as Severity] && unmitigated[s] > 0);
  const verdict = unmitigated.critical > 0 ? "FAIL — unmitigated critical conflicts/critical access"
    : unmitigated.high > 0 ? "FAIL — unmitigated high risks"
    : findings.length ? "PASS WITH FINDINGS — no unmitigated critical/high"
    : "PASS — no conflicts or critical access found in supplied exports";

  return {
    tool: "sap-sod-open", version: VERSION, asOf: cfg.asOf, sid: cfg.sid,
    ruleset: { name: ruleset.name, version: ruleset.version, risks: ruleset.risks.length, functions: ruleset.functions.length },
    sources: data.sources, warnings: data.warnings,
    summary: {
      usersAnalysed: data.users.length, usersWithFindings: perUser.size,
      sodFindings: findings.filter((x) => x.kind === "sod").length,
      criticalFindings: findings.filter((x) => x.kind === "critical").length,
      unmitigated, mitigated: findings.filter((x) => x.residualSeverity === "mitigated").length,
      expiredControls, verdict,
    },
    heatmap: [...heat.values()].sort((a, b) => b.total - a.total),
    userRanking, findings, exitCode: fail ? 1 : 0,
  };
}
