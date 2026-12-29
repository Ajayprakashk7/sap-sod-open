import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  analyze, anonymiseResult, evaluateFunction, loadExports, renderHtml, renderMarkdown,
  resolveEffectiveAccess, STARTER_RULESET, validateRuleset, valueMatches, valuesOverlap,
} from "../dist/index.js";

const AS_OF = "2026-12-30";
function emptyData() {
  return { users: [], assignments: [], composites: [], roles: [], authValues: [], orgLevels: [],
    directProfiles: [], directAuths: [], usage: [], sources: [], warnings: [] };
}
function addUser(data, user, opts = {}) {
  data.users.push({ user, type: opts.type ?? "A", locked: "0", lastLogon: "lastLogon" in opts ? opts.lastLogon : "2026-12-29",
    created: "2024-01-01", validFrom: null, validTo: opts.validTo ?? null, userGroup: "" });
}
/** Grant a starter function fully (tcode + every condition) via a fresh role. */
function grantFunction(data, user, fnId, orgValue = "1000", roleName = null) {
  const fn = STARTER_RULESET.functions.find((f) => f.id === fnId);
  const role = roleName ?? `Z_${fnId}_${user}`;
  data.assignments.push({ role, user, from: null, to: null, excluded: false });
  data.authValues.push({ role, object: "S_TCODE", field: "TCD", low: fn.transactions[0], high: "", deleted: false, authName: "" });
  for (const cond of fn.conditions) {
    const isOrg = fn.orgField === cond.field;
    const low = isOrg ? orgValue : cond.values.find((v) => v !== "*") ?? "*";
    data.authValues.push({ role, object: cond.object, field: cond.field, low, high: "", deleted: false, authName: "" });
  }
  return role;
}
const run = (data, mitigations = [], cfg = {}) => analyze(data, STARTER_RULESET, mitigations, { asOf: AS_OF, ...cfg });
const ids = (r, user) => r.findings.filter((f) => !user || f.user === user).map((f) => f.id);

test("starter ruleset is valid, >=25 risks, no T-code-only functions", () => {
  assert.deepEqual(validateRuleset(STARTER_RULESET), []);
  assert.ok(STARTER_RULESET.risks.length >= 25, `risks=${STARTER_RULESET.risks.length}`);
  for (const fn of STARTER_RULESET.functions) assert.ok(fn.conditions.length >= 1, fn.id);
  const processes = new Set(STARTER_RULESET.risks.map((r) => r.process));
  for (const p of ["P2P", "O2C", "FI", "BASIS", "HR"]) assert.ok(processes.has(p), p);
});

test("every starter risk fires when both functions granted, not with one side", () => {
  for (const risk of STARTER_RULESET.risks) {
    const both = emptyData(); addUser(both, "U1");
    grantFunction(both, "U1", risk.functionA); grantFunction(both, "U1", risk.functionB);
    assert.ok(ids(run(both), "U1").includes(risk.id), `${risk.id} should fire`);
    const one = emptyData(); addUser(one, "U1");
    grantFunction(one, "U1", risk.functionA);
    assert.ok(!ids(run(one), "U1").includes(risk.id), `${risk.id} must not fire on one side`);
  }
});

test("T-code-only access does not fire (authorization values required)", () => {
  const data = emptyData(); addUser(data, "U1");
  data.assignments.push({ role: "Z_TC", user: "U1", from: null, to: null, excluded: false });
  for (const t of ["XK02", "F110"]) data.authValues.push({ role: "Z_TC", object: "S_TCODE", field: "TCD", low: t, high: "", deleted: false, authName: "" });
  assert.ok(!ids(run(data)).includes("SOD-P2P-01"));
});

test("org-level separation prevents conflict; same org fires; wildcard fires", () => {
  const sep = emptyData(); addUser(sep, "U1");
  grantFunction(sep, "U1", "VENDOR_MASTER", "2000"); grantFunction(sep, "U1", "PAYMENT_RUN", "1000");
  assert.ok(!ids(run(sep)).includes("SOD-P2P-01"), "different BUKRS must not conflict");
  const same = emptyData(); addUser(same, "U1");
  grantFunction(same, "U1", "VENDOR_MASTER", "1000"); grantFunction(same, "U1", "PAYMENT_RUN", "1000");
  const hit = run(same).findings.find((f) => f.id === "SOD-P2P-01");
  assert.ok(hit && hit.orgScope.includes("1000"));
  const wild = emptyData(); addUser(wild, "U1");
  grantFunction(wild, "U1", "VENDOR_MASTER", "*"); grantFunction(wild, "U1", "PAYMENT_RUN", "1000");
  assert.ok(ids(run(wild)).includes("SOD-P2P-01"), "wildcard org overlaps everything");
});

test("composite expansion, cycle safety, inactive role and validity dates", () => {
  const data = emptyData(); addUser(data, "U1"); addUser(data, "U2"); addUser(data, "U3");
  data.composites.push({ composite: "Z_COMP", child: "Z_CHILD" }, { composite: "Z_CHILD", child: "Z_COMP" });
  const role = grantFunction(data, "U1", "VENDOR_MASTER", "1000", "Z_CHILD");
  data.assignments = data.assignments.filter((a) => a.user !== "U1");
  data.assignments.push({ role: "Z_COMP", user: "U1", from: null, to: null, excluded: false });
  grantFunction(data, "U1", "PAYMENT_RUN", "1000");
  assert.ok(ids(run(data), "U1").includes("SOD-P2P-01"), "composite child grants count");
  // expired assignment for U2
  grantFunction(data, "U2", "VENDOR_MASTER", "1000"); grantFunction(data, "U2", "PAYMENT_RUN", "1000");
  for (const a of data.assignments.filter((x) => x.user === "U2")) a.to = "2025-12-31";
  assert.ok(!ids(run(data), "U2").includes("SOD-P2P-01"), "expired assignments excluded");
  // inactive role for U3
  const r3 = grantFunction(data, "U3", "VENDOR_MASTER", "1000"); grantFunction(data, "U3", "PAYMENT_RUN", "1000");
  data.roles.push({ role: r3, text: "", inactive: true });
  assert.ok(!ids(run(data), "U3").includes("SOD-P2P-01"), "inactive roles excluded");
  assert.ok(role);
});

test("AGR_1252 org levels: placeholder substitution and wildcard narrowing", () => {
  const data = emptyData(); addUser(data, "U1");
  const vRole = grantFunction(data, "U1", "VENDOR_MASTER", "$BUKRS");
  data.orgLevels.push({ role: vRole, variable: "$BUKRS", object: "", field: "", low: "2000", high: "" });
  const pRole = grantFunction(data, "U1", "PAYMENT_RUN", "*");
  data.orgLevels.push({ role: pRole, variable: "$BUKRS", object: "", field: "", low: "1000", high: "" });
  assert.ok(!ids(run(data)).includes("SOD-P2P-01"), "org levels 2000 vs 1000 separate the functions");
  const access = resolveEffectiveAccess(data, AS_OF).get("U1");
  const bukrs = access.grants.filter((g) => g.field === "BUKRS").map((g) => g.low).sort();
  assert.deepEqual(bukrs, ["1000", "2000"]);
});

test("value matching: ranges, patterns, wildcard", () => {
  assert.ok(valueMatches("1000", "1999", "1500"));
  assert.ok(!valueMatches("1000", "1999", "2000"));
  assert.ok(valueMatches("Z*", "", "Z_VENDOR"));
  assert.ok(valueMatches("*", "", "ANYTHING"));
  assert.ok(valueMatches("01", "", "01") && !valueMatches("01", "", "02"));
  assert.ok(valuesOverlap("1000", "1999", "1500", ""));
  assert.ok(!valuesOverlap("1000", "", "2000", ""));
  assert.ok(valuesOverlap("*", "", "2000", ""));
});

test("SAP_ALL: critical + dormant, no per-risk enumeration", () => {
  const data = emptyData(); addUser(data, "OLD_ADMIN", { lastLogon: "2024-01-05" });
  data.directProfiles.push({ user: "OLD_ADMIN", profile: "SAP_ALL" });
  const r = run(data);
  assert.ok(ids(r).includes("CRIT-SAP-ALL"));
  assert.ok(ids(r).includes("CRIT-DORMANT-SAP-ALL"));
  assert.equal(r.summary.sodFindings, 0);
  assert.equal(r.exitCode, 1);
});

test("critical access checks and dormant critical user", () => {
  const data = emptyData(); addUser(data, "U1", { lastLogon: null });
  grantFunction(data, "U1", "USER_ADMIN");
  data.assignments.push({ role: "Z_TABU", user: "U1", from: null, to: null, excluded: false });
  data.authValues.push(
    { role: "Z_TABU", object: "S_TCODE", field: "TCD", low: "SM30", high: "", deleted: false, authName: "" },
    { role: "Z_TABU", object: "S_TABU_DIS", field: "ACTVT", low: "02", high: "", deleted: false, authName: "" },
    { role: "Z_TABU", object: "S_TABU_DIS", field: "DICBERCLS", low: "*", high: "", deleted: false, authName: "" });
  const r = run(data);
  for (const id of ["CRIT-USER-ADMIN", "CRIT-TABLE-ALL", "CRIT-DORMANT-CRITICAL"]) assert.ok(ids(r).includes(id), id);
});

test("mitigating controls: active mitigates, expired re-fires", () => {
  const data = emptyData(); addUser(data, "U1");
  grantFunction(data, "U1", "VENDOR_MASTER"); grantFunction(data, "U1", "PAYMENT_RUN");
  const active = run(data, [{ riskId: "SOD-P2P-01", user: "U1", control: "Independent proposal review", owner: "AP_LEAD", reviewDate: "2027-06-30" }]);
  const f1 = active.findings.find((f) => f.id === "SOD-P2P-01");
  assert.equal(f1.residualSeverity, "mitigated");
  assert.equal(active.summary.mitigated >= 1, true);
  const expired = run(data, [{ riskId: "SOD-P2P-01", user: "*", control: "Old review", owner: "AP_LEAD", reviewDate: "2026-01-31" }]);
  const f2 = expired.findings.find((f) => f.id === "SOD-P2P-01");
  assert.equal(f2.mitigation.status, "expired");
  assert.equal(f2.residualSeverity, "critical");
  assert.equal(expired.summary.expiredControls, 1);
});

test("ST03N usage weighting note", () => {
  const data = emptyData(); addUser(data, "U1");
  grantFunction(data, "U1", "VENDOR_MASTER"); grantFunction(data, "U1", "PAYMENT_RUN");
  data.usage.push({ user: "U1", tcode: "XK01", executions: 10, lastUsed: null });
  const f = run(data).findings.find((x) => x.id === "SOD-P2P-01");
  assert.match(f.usageNote, /dormant side/);
});

test("evidence chain shows user -> role -> object/field=value", () => {
  const data = emptyData(); addUser(data, "U1");
  grantFunction(data, "U1", "VENDOR_MASTER", "1000", "Z_VENDOR_ROLE");
  grantFunction(data, "U1", "PAYMENT_RUN", "1000", "Z_PAY_ROLE");
  const f = run(data).findings.find((x) => x.id === "SOD-P2P-01");
  assert.ok(f.evidence.some((e) => e.chain.includes("U1 → Z_VENDOR_ROLE → F_LFA1_BUK/BUKRS=1000")));
  assert.ok(f.evidence.some((e) => e.chain.includes("Z_PAY_ROLE")));
});

test("anonymiser removes users, roles, SID and owners", () => {
  const data = emptyData(); addUser(data, "SECRET_USER");
  grantFunction(data, "SECRET_USER", "VENDOR_MASTER", "1000", "Z_SECRET_ROLE");
  grantFunction(data, "SECRET_USER", "PAYMENT_RUN", "1000", "Z_PAY_ROLE");
  const r = anonymiseResult(run(data,
    [{ riskId: "SOD-P2P-01", user: "SECRET_USER", control: "review", owner: "BOSS_NAME", reviewDate: "2027-01-01" }],
    { sid: "PRD" }));
  const blob = JSON.stringify(r) + renderMarkdown(r) + renderHtml(r);
  for (const leak of ["SECRET_USER", "Z_SECRET_ROLE", "Z_PAY_ROLE", "BOSS_NAME"]) assert.ok(!blob.includes(leak), leak);
  assert.match(blob, /USER-001/);
});

test("HTML escaping", () => {
  const data = emptyData(); addUser(data, "U<script>1");
  grantFunction(data, "U<script>1", "VENDOR_MASTER"); grantFunction(data, "U<script>1", "PAYMENT_RUN");
  const html = renderHtml(run(data));
  assert.ok(!html.includes("<script>1"));
  assert.ok(html.includes("&lt;script&gt;"));
});

test("exit codes honour --fail-on threshold", () => {
  const data = emptyData(); addUser(data, "U1");
  grantFunction(data, "U1", "PR_CREATE"); grantFunction(data, "U1", "PO_CREATE"); // medium only pair (plus maybe others)
  assert.equal(run(data, [], { failOn: "never" }).exitCode, 0);
  const clean = emptyData(); addUser(clean, "U1"); grantFunction(clean, "U1", "JOURNAL_POST");
  assert.equal(run(clean).exitCode, 0);
  assert.match(run(clean).summary.verdict, /PASS/);
});

test("loader: sample exports, aliases, hashes; CLI end-to-end", () => {
  const dir = new URL("../examples/sample-exports/", import.meta.url).pathname;
  const data = loadExports(dir);
  assert.equal(data.users.length, 8);
  assert.ok(data.sources.every((s) => /^[0-9a-f]{64}$/.test(s.sha256)));
  const out = mkdtempSync(join(tmpdir(), "sod-"));
  try {
    execFileSync(process.execPath, ["dist/cli.js", "analyze", dir, "--out", out, "--name", "r",
      "--as-of", AS_OF, "--anonymise", "--fail-on", "never"], { cwd: new URL("..", import.meta.url).pathname });
    const report = JSON.parse(readFileSync(join(out, "r.json"), "utf8"));
    assert.ok(report.summary.sodFindings >= 3);
    assert.ok(!JSON.stringify(report).includes("APAY_CLERK"), "anonymised CLI output");
    // failing gate exits 1
    assert.throws(() => execFileSync(process.execPath, ["dist/cli.js", "analyze", dir, "--out", out,
      "--as-of", AS_OF, "--fail-on", "critical"], { cwd: new URL("..", import.meta.url).pathname, stdio: "pipe" }));
  } finally { rmSync(out, { recursive: true, force: true }); }
});

test("loader rejects missing required exports with clear error", () => {
  const out = mkdtempSync(join(tmpdir(), "sod-empty-"));
  try {
    writeFileSync(join(out, "usr02.csv"), "BNAME\nU1\n");
    assert.throws(() => loadExports(out), /Missing required export AGR_USERS/);
  } finally { rmSync(out, { recursive: true, force: true }); }
});

test("evaluateFunction returns null without tcode even with auth values", () => {
  const data = emptyData(); addUser(data, "U1");
  const role = grantFunction(data, "U1", "PAYMENT_RUN");
  data.authValues = data.authValues.filter((a) => !(a.role === role && a.object === "S_TCODE"));
  const access = resolveEffectiveAccess(data, AS_OF).get("U1");
  const fn = STARTER_RULESET.functions.find((f) => f.id === "PAYMENT_RUN");
  assert.equal(evaluateFunction(access, fn), null);
});
