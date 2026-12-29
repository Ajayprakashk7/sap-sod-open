import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parseDelimited, pick, sapDate, truthyFlag } from "./csv.js";
import type { ExportData, Mitigation, SourceInfo } from "./types.js";

export const TABLE_FILES: Record<string, string[]> = {
  USR02: ["usr02"],
  AGR_USERS: ["agr_users", "agrusers"],
  AGR_AGRS: ["agr_agrs", "agragrs"],
  AGR_1251: ["agr_1251", "agr1251"],
  AGR_1252: ["agr_1252", "agr1252"],
  AGR_DEFINE: ["agr_define", "agrdefine"],
  UST04: ["ust04"],
  UST12: ["ust12"],
  ST03N: ["st03n", "usage"],
};
const REQUIRED = ["USR02", "AGR_USERS", "AGR_1251"];

function findFile(dir: string, bases: string[]): string | null {
  if (!existsSync(dir)) return null;
  const files = readdirSync(dir);
  for (const base of bases) {
    const hit = files.find((f) => {
      const stem = f.toLowerCase().replace(/\.(csv|tsv|txt|json)$/, "");
      return stem === base || stem.startsWith(base + "_") || stem.startsWith(base + "-");
    });
    if (hit) return join(dir, hit);
  }
  return null;
}
function readRows(path: string): { rows: Record<string, string>[]; sha256: string } {
  const buf = readFileSync(path);
  const sha256 = createHash("sha256").update(buf).digest("hex");
  const text = buf.toString("utf8");
  if (path.toLowerCase().endsWith(".json")) {
    const parsed = JSON.parse(text) as unknown;
    const arr = Array.isArray(parsed) ? parsed : (parsed as { rows?: unknown[] }).rows ?? [];
    const rows = (arr as Record<string, unknown>[]).map((r) => {
      const o: Record<string, string> = {};
      for (const [k, v] of Object.entries(r)) o[k] = v === null || v === undefined ? "" : String(v);
      return o;
    });
    return { rows, sha256 };
  }
  return { rows: parseDelimited(text), sha256 };
}

export function loadExports(dir: string): ExportData {
  const data: ExportData = {
    users: [], assignments: [], composites: [], roles: [], authValues: [], orgLevels: [],
    directProfiles: [], directAuths: [], usage: [], sources: [], warnings: [],
  };
  const raw: Record<string, Record<string, string>[]> = {};
  for (const [table, bases] of Object.entries(TABLE_FILES)) {
    const path = findFile(dir, bases);
    if (!path) {
      if (REQUIRED.includes(table)) throw new Error(`Missing required export ${table} (expected ${bases[0]}.csv/.json in ${dir})`);
      data.warnings.push(`${table} export not supplied — related checks are limited (see README export list).`);
      raw[table] = [];
      continue;
    }
    const { rows, sha256 } = readRows(path);
    raw[table] = rows;
    const info: SourceInfo = { table, file: path.split("/").pop() ?? path, rows: rows.length, sha256 };
    data.sources.push(info);
  }
  const up = (s: string) => s.trim().toUpperCase();
  data.users = raw.USR02.map((r) => ({
    user: up(pick(r, ["BNAME", "UNAME", "USER", "USERID", "USER_ID"])),
    type: up(pick(r, ["USTYP", "USERTYPE", "USER_TYPE", "TYPE"])) || "A",
    locked: pick(r, ["UFLAG", "LOCKED", "LOCK"]),
    lastLogon: sapDate(pick(r, ["TRDAT", "LASTLOGON", "LAST_LOGON", "LASTLOGINDATE"])),
    created: sapDate(pick(r, ["ERDAT", "CREATED", "CREATIONDATE"])),
    validFrom: sapDate(pick(r, ["GLTGV", "VALIDFROM", "VALID_FROM"])),
    validTo: sapDate(pick(r, ["GLTGB", "VALIDTO", "VALID_TO"])),
    userGroup: pick(r, ["CLASS", "USERGROUP", "USER_GROUP"]),
  })).filter((u) => u.user);
  data.assignments = raw.AGR_USERS.map((r) => ({
    role: up(pick(r, ["AGR_NAME", "ROLE", "ROLENAME"])),
    user: up(pick(r, ["UNAME", "BNAME", "USER"])),
    from: sapDate(pick(r, ["FROM_DAT", "FROMDAT", "VALIDFROM"])),
    to: sapDate(pick(r, ["TO_DAT", "TODAT", "VALIDTO"])),
    excluded: truthyFlag(pick(r, ["EXCLUDE", "EXCLUDED"])),
  })).filter((a) => a.role && a.user);
  data.composites = raw.AGR_AGRS.map((r) => ({
    composite: up(pick(r, ["AGR_NAME", "COMPOSITE", "PARENT", "COMPOSITEROLE"])),
    child: up(pick(r, ["CHILD_AGR", "CHILD", "SINGLEROLE", "CHILDROLE"])),
  })).filter((c) => c.composite && c.child);
  data.roles = raw.AGR_DEFINE.map((r) => ({
    role: up(pick(r, ["AGR_NAME", "ROLE"])),
    text: pick(r, ["TEXT", "DESCRIPTION", "ROLE_TEXT"]),
    inactive: truthyFlag(pick(r, ["INACTIVE", "DELETED"])) || /inactive|disabled/i.test(pick(r, ["STATUS", "ACTIVE"])),
  })).filter((r) => r.role);
  data.authValues = raw.AGR_1251.map((r) => ({
    role: up(pick(r, ["AGR_NAME", "ROLE"])),
    object: up(pick(r, ["OBJECT", "OBJCT", "AUTHOBJECT", "AUTHORIZATIONOBJECT"])),
    field: up(pick(r, ["FIELD", "AUTHFIELD"])),
    low: pick(r, ["LOW", "VON", "VALUE", "VALUEFROM"]).trim(),
    high: pick(r, ["HIGH", "BIS", "VALUETO"]).trim(),
    deleted: truthyFlag(pick(r, ["DELETED", "INACTIVE"])),
    authName: pick(r, ["AUTH", "AUTHORIZATION", "AUTHNAME"]),
  })).filter((a) => a.role && a.object && a.field);
  data.orgLevels = raw.AGR_1252.map((r) => ({
    role: up(pick(r, ["AGR_NAME", "ROLE"])),
    variable: up(pick(r, ["VARBL", "VARIABLE", "ORGLEVEL", "ORG_LEVEL"])),
    object: up(pick(r, ["OBJECT", "OBJCT"])),
    field: up(pick(r, ["FIELD"])),
    low: pick(r, ["LOW", "VON", "VALUE"]).trim(),
    high: pick(r, ["HIGH", "BIS", "VALUETO"]).trim(),
  })).filter((o) => o.role && (o.variable || o.field));
  data.directProfiles = raw.UST04.map((r) => ({
    user: up(pick(r, ["BNAME", "UNAME", "USER"])),
    profile: up(pick(r, ["PROFILE", "PROFN", "PROFILENAME"])),
  })).filter((p) => p.user && p.profile);
  data.directAuths = raw.UST12.map((r) => ({
    user: up(pick(r, ["BNAME", "UNAME", "USER"])),
    object: up(pick(r, ["OBJCT", "OBJECT"])),
    field: up(pick(r, ["FIELD"])),
    low: pick(r, ["VON", "LOW", "VALUE"]).trim(),
    high: pick(r, ["BIS", "HIGH", "VALUETO"]).trim(),
    profile: up(pick(r, ["AUTH", "PROFILE"])),
  })).filter((a) => a.user && a.object && a.field);
  data.usage = raw.ST03N.map((r) => ({
    user: up(pick(r, ["BNAME", "UNAME", "USER", "ACCOUNT"])),
    tcode: up(pick(r, ["TCODE", "TRANSACTION", "ENTRYID", "REPORT"])),
    executions: Number(pick(r, ["EXECUTIONS", "COUNT", "DIALOGSTEPS", "STEPS", "CALLS"]).replace(/[^0-9.]/g, "")) || 0,
    lastUsed: sapDate(pick(r, ["LASTUSED", "LAST_USED", "DATE"])),
  })).filter((u) => u.user && u.tcode);
  if (data.users.length === 0) throw new Error("USR02 export contained no users");
  return data;
}

export function loadMitigations(path: string | null, dir: string): Mitigation[] {
  const file = path ?? findFile(dir, ["mitigations", "mitigating-controls", "controls"]);
  if (!file || !existsSync(file)) return [];
  const { rows } = readRows(file);
  return rows.map((r) => ({
    riskId: pick(r, ["RISKID", "RISK_ID", "RISK", "CHECK", "ID"]).trim(),
    user: pick(r, ["USER", "BNAME", "UNAME"]).trim().toUpperCase() || "*",
    control: pick(r, ["CONTROL", "MITIGATION", "DESCRIPTION"]).trim(),
    owner: pick(r, ["OWNER", "CONTROL_OWNER"]).trim(),
    reviewDate: sapDate(pick(r, ["REVIEWDATE", "REVIEW_DATE", "EXPIRES", "EXPIRY", "VALIDTO"])),
  })).filter((m) => m.riskId && m.control);
}
