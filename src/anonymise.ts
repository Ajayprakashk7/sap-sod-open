import type { AnalysisResult } from "./types.js";

/** Stable pseudonyms for users/roles/SID so reports can be shared with auditors. */
export function anonymiseResult(result: AnalysisResult): AnalysisResult {
  const users = new Map<string, string>();
  const roles = new Map<string, string>();
  const userName = (u: string) => {
    if (!users.has(u)) users.set(u, `USER-${String(users.size + 1).padStart(3, "0")}`);
    return users.get(u)!;
  };
  const scrub = (text: string): string => {
    let out = text;
    for (const [real, pseudo] of [...users.entries()].sort((a, b) => b[0].length - a[0].length)) {
      out = out.split(real).join(pseudo);
    }
    // Role names look like Z_..., Y_..., /NS/... in evidence chains
    out = out.replace(/\b[ZY]_[A-Z0-9_]{2,}\b/g, (m) => {
      if (!roles.has(m)) roles.set(m, `ROLE-${String(roles.size + 1).padStart(3, "0")}`);
      return roles.get(m)!;
    });
    if (result.sid) out = out.split(result.sid).join("SID-XXX");
    return out;
  };
  // Register users first so chains scrub consistently
  for (const f of result.findings) userName(f.user);
  for (const r of result.userRanking) userName(r.user);
  const copy: AnalysisResult = JSON.parse(JSON.stringify(result)) as AnalysisResult;
  copy.sid = copy.sid ? "SID-XXX" : copy.sid;
  for (const f of copy.findings) {
    f.user = userName(f.user);
    f.description = scrub(f.description);
    f.remediation = scrub(f.remediation);
    if (f.usageNote) f.usageNote = scrub(f.usageNote);
    for (const e of f.evidence) { e.detail = scrub(e.detail); e.chain = scrub(e.chain); }
    if (f.mitigation) { f.mitigation.control = scrub(f.mitigation.control); f.mitigation.owner = f.mitigation.owner ? "OWNER-XXX" : ""; }
  }
  for (const r of copy.userRanking) r.user = userName(r.user);
  copy.warnings = copy.warnings.map(scrub);
  return copy;
}
