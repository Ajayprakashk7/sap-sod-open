import type { EffectiveAccess, ExportData, Grant } from "./types.js";

/** Org-level field -> PFCG variable. */
export const ORG_VARIABLES: Record<string, string> = {
  BUKRS: "$BUKRS", WERKS: "$WERKS", VKORG: "$VKORG", EKORG: "$EKORG", LGORT: "$LGORT",
  VTWEG: "$VTWEG", SPART: "$SPART", KOKRS: "$KOKRS", GSBER: "$GSBER", PRCTR: "$PRCTR",
  BRSCH: "$BRSCH", PERSA: "$PERSA", LAND1: "$LAND1", BWKEY: "$BWKEY", VSTEL: "$VSTEL",
};
const FAR_FUTURE = "9999-12-31";
export function dateInRange(asOf: string, from: string | null, to: string | null): boolean {
  if (from && asOf < from) return false;
  if (to && to !== FAR_FUTURE && asOf > to) return false;
  return true;
}

/** Expand a role through composites. Returns [role, path] for contributing roles.
 *  A role that is both composite and carries own authorization values contributes both.
 *  Cycle-safe. */
export function expandRole(role: string, composites: Map<string, string[]>, hasAuth: Set<string> = new Set(),
  seen = new Set<string>(), path: string[] = []): { role: string; path: string[] }[] {
  if (seen.has(role)) return hasAuth.has(role) ? [{ role, path: [...path, role] }] : [];
  const children = composites.get(role);
  if (!children || children.length === 0) return [{ role, path: [...path, role] }];
  const nextSeen = new Set(seen); nextSeen.add(role);
  const out: { role: string; path: string[] }[] = [];
  if (hasAuth.has(role)) out.push({ role, path: [...path, role] });
  for (const child of children) out.push(...expandRole(child, composites, hasAuth, nextSeen, [...path, `${role} (composite)`]));
  return out;
}

export function resolveEffectiveAccess(data: ExportData, asOf: string): Map<string, EffectiveAccess> {
  const composites = new Map<string, string[]>();
  for (const c of data.composites) {
    const arr = composites.get(c.composite) ?? []; arr.push(c.child); composites.set(c.composite, arr);
  }
  const inactive = new Set(data.roles.filter((r) => r.inactive).map((r) => r.role));
  const authByRole = new Map<string, typeof data.authValues>();
  for (const a of data.authValues) {
    if (a.deleted) continue;
    const arr = authByRole.get(a.role) ?? []; arr.push(a); authByRole.set(a.role, arr);
  }
  const orgByRole = new Map<string, typeof data.orgLevels>();
  for (const o of data.orgLevels) { const arr = orgByRole.get(o.role) ?? []; arr.push(o); orgByRole.set(o.role, arr); }
  const profilesByUser = new Map<string, string[]>();
  for (const p of data.directProfiles) { const arr = profilesByUser.get(p.user) ?? []; arr.push(p.profile); profilesByUser.set(p.user, arr); }
  const directByUser = new Map<string, typeof data.directAuths>();
  for (const a of data.directAuths) { const arr = directByUser.get(a.user) ?? []; arr.push(a); directByUser.set(a.user, arr); }
  const assignByUser = new Map<string, typeof data.assignments>();
  for (const a of data.assignments) { const arr = assignByUser.get(a.user) ?? []; arr.push(a); assignByUser.set(a.user, arr); }

  const result = new Map<string, EffectiveAccess>();
  for (const user of data.users) {
    const access: EffectiveAccess = {
      user: user.user, roles: [], assignedRoles: [],
      profiles: profilesByUser.get(user.user) ?? [], grants: [], tcodes: new Map(),
    };
    const userValid = dateInRange(asOf, user.validFrom, user.validTo);
    if (userValid) {
      for (const asg of assignByUser.get(user.user) ?? []) {
        if (asg.excluded) continue;
        if (!dateInRange(asOf, asg.from, asg.to)) continue;
        access.assignedRoles.push(asg.role);
        for (const leaf of expandRole(asg.role, composites, new Set(authByRole.keys()))) {
          if (inactive.has(leaf.role)) continue;
          if (!access.roles.includes(leaf.role)) access.roles.push(leaf.role);
          const orgs = orgByRole.get(leaf.role) ?? [];
          for (const av of authByRole.get(leaf.role) ?? []) {
            for (const g of materialise(user.user, leaf.path, leaf.role, av.object, av.field, av.low, av.high, orgs)) {
              access.grants.push(g);
            }
          }
        }
      }
      for (const da of directByUser.get(user.user) ?? []) {
        access.grants.push({
          user: user.user, path: [`profile:${da.profile || "direct"}`], sourceRole: da.profile || "direct",
          object: da.object, field: da.field, low: da.low, high: da.high,
        });
      }
      // SAP_ALL / SAP_NEW effectively grant everything; model as wildcard grants so
      // SoD + critical checks see the truth instead of "no role data".
      for (const profile of access.profiles) {
        if (profile === "SAP_ALL" || profile === "SAP_NEW") {
          access.grants.push({ user: user.user, path: [`profile:${profile}`], sourceRole: profile, object: "*", field: "*", low: "*", high: "" });
          access.grants.push({ user: user.user, path: [`profile:${profile}`], sourceRole: profile, object: "S_TCODE", field: "TCD", low: "*", high: "" });
        }
      }
    }
    for (const g of access.grants) {
      if (g.object === "S_TCODE" && g.field === "TCD") {
        const arr = access.tcodes.get(g.low.toUpperCase()) ?? []; arr.push(g); access.tcodes.set(g.low.toUpperCase(), arr);
      }
    }
    result.set(user.user, access);
  }
  return result;
}

function materialise(user: string, path: string[], role: string, object: string, field: string, low: string, high: string,
  orgs: { variable: string; field: string; low: string; high: string }[]): Grant[] {
  const base: Grant = { user, path, sourceRole: role, object, field, low, high };
  // Placeholder value like $BUKRS in AGR_1251 -> substitute AGR_1252 org levels.
  if (low.startsWith("$")) {
    const matches = orgs.filter((o) => o.variable === low.toUpperCase() || o.field === field);
    if (matches.length === 0) return [{ ...base, orgNote: `unresolved org placeholder ${low} (no AGR_1252 row) — treated as unrestricted` , low: "*"}];
    return matches.map((o) => ({ ...base, low: o.low, high: o.high, orgNote: `org level ${low}=${o.low}${o.high ? ".." + o.high : ""} from AGR_1252` }));
  }
  // Wildcard org field narrowed by AGR_1252 (PFCG stores the maintained org level there).
  const variable = ORG_VARIABLES[field];
  if (variable && low === "*" && !high) {
    const matches = orgs.filter((o) => o.variable === variable || o.field === field);
    if (matches.length > 0) {
      return matches.map((o) => ({ ...base, low: o.low, high: o.high, orgNote: `wildcard narrowed by org level ${variable}=${o.low}${o.high ? ".." + o.high : ""}` }));
    }
  }
  return [base];
}

/** Does a grant value (low..high, patterns with *) cover the wanted value? */
export function valueMatches(low: string, high: string, wanted: string): boolean {
  const lo = low.trim().toUpperCase(), hi = high.trim().toUpperCase(), w = wanted.trim().toUpperCase();
  if (w === "*") return lo !== "";
  if (lo === "*") return true;
  if (hi) return compareVal(lo, w) <= 0 && compareVal(w, hi) <= 0;
  if (lo.includes("*") || lo.includes("+")) return patternMatch(lo, w);
  return lo === w;
}
export function patternMatch(pattern: string, value: string): boolean {
  const rx = new RegExp("^" + pattern.split("").map((c) => c === "*" ? ".*" : c === "+" ? "." : escapeRx(c)).join("") + "$");
  return rx.test(value);
}
function escapeRx(c: string): string { return c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }
export function compareVal(a: string, b: string): number {
  const na = Number(a), nb = Number(b);
  if (!Number.isNaN(na) && !Number.isNaN(nb) && /^\d+$/.test(a) && /^\d+$/.test(b)) return na - nb;
  return a < b ? -1 : a > b ? 1 : 0;
}
/** Do two grant value-sets overlap? (org-scope intersection) */
export function valuesOverlap(aLow: string, aHigh: string, bLow: string, bHigh: string): boolean {
  const a = aLow.trim().toUpperCase(), b = bLow.trim().toUpperCase();
  if (a === "*" || b === "*") return true;
  if (valueMatches(a, aHigh, b.replace(/\*/g, "X"))) return true;
  if (valueMatches(b, bHigh, a.replace(/\*/g, "X"))) return true;
  if (aHigh && bHigh) return compareVal(a, bHigh) <= 0 && compareVal(b, aHigh) <= 0;
  return false;
}
export function grantMatches(access: EffectiveAccess, object: string, field: string, values: string[]): Grant[] {
  return access.grants.filter((g) =>
    (g.object === object || g.object === "*") &&
    (g.field === field || g.field === "*") &&
    values.some((v) => valueMatches(g.low, g.high, v)));
}
export function tcodeGrants(access: EffectiveAccess, tcodes: string[]): Grant[] {
  const out: Grant[] = [];
  for (const g of access.grants) {
    if (g.object !== "S_TCODE" || g.field !== "TCD") continue;
    if (tcodes.some((t) => valueMatches(g.low, g.high, t))) out.push(g);
  }
  return out;
}
export function chainOf(g: Grant): string {
  const val = g.high ? `${g.low}..${g.high}` : g.low;
  return `${g.user} → ${g.path.join(" → ")} → ${g.object}/${g.field}=${val}${g.orgNote ? ` (${g.orgNote})` : ""}`;
}
