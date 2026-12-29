export type Severity = "critical" | "high" | "medium" | "low";
export const SEVERITY_ORDER: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };

export interface SapUser {
  user: string;
  type: string; // USTYP: A dialog, B system, C communication, S service, L reference
  locked: string;
  lastLogon: string | null; // ISO date
  created: string | null;
  validFrom: string | null;
  validTo: string | null;
  userGroup: string;
}
export interface RoleAssignment { role: string; user: string; from: string | null; to: string | null; excluded: boolean }
export interface CompositeLink { composite: string; child: string }
export interface RoleDef { role: string; text: string; inactive: boolean }
export interface AuthValue { role: string; object: string; field: string; low: string; high: string; deleted: boolean; authName: string }
export interface OrgLevel { role: string; variable: string; object: string; field: string; low: string; high: string }
export interface DirectProfile { user: string; profile: string }
export interface DirectAuth { user: string; object: string; field: string; low: string; high: string; profile: string }
export interface UsageRow { user: string; tcode: string; executions: number; lastUsed: string | null }

export interface ExportData {
  users: SapUser[];
  assignments: RoleAssignment[];
  composites: CompositeLink[];
  roles: RoleDef[];
  authValues: AuthValue[];
  orgLevels: OrgLevel[];
  directProfiles: DirectProfile[];
  directAuths: DirectAuth[];
  usage: UsageRow[];
  sources: SourceInfo[];
  warnings: string[];
}
export interface SourceInfo { table: string; file: string; rows: number; sha256: string }

export interface Grant {
  user: string;
  /** e.g. ["Z_AP_CLERK (composite)", "Z_VENDOR_MAINT"] or ["profile:SAP_ALL"] */
  path: string[];
  sourceRole: string;
  object: string;
  field: string;
  low: string;
  high: string;
  orgNote?: string;
}
export interface EffectiveAccess {
  user: string;
  roles: string[]; // expanded single roles actually contributing
  assignedRoles: string[];
  profiles: string[];
  grants: Grant[];
  tcodes: Map<string, Grant[]>;
}

export interface AuthCondition { object: string; field: string; values: string[] }
export interface SodFunction {
  id: string;
  name: string;
  process: string;
  transactions: string[];
  conditions: AuthCondition[];
  /** org scope is read from grants matching this condition, e.g. BUKRS */
  orgField?: string;
}
export interface SodRisk {
  id: string;
  name: string;
  process: string;
  severity: Severity;
  functionA: string;
  functionB: string;
  description: string;
  remediation: string;
}
export interface Ruleset {
  name: string;
  version: string;
  note: string;
  functions: SodFunction[];
  risks: SodRisk[];
}

export interface Mitigation {
  riskId: string; // SoD risk id or critical-check id
  user: string; // user id or *
  control: string;
  owner: string;
  reviewDate: string | null;
}
export interface Config {
  asOf: string;
  dormantDays: number;
  failOn: Severity | "never";
  anonymise: boolean;
  sid: string;
  disabledChecks: string[];
  severityOverrides: Record<string, Severity>;
}

export interface EvidenceStep { functionId: string; functionName: string; detail: string; chain: string }
export interface Finding {
  id: string; // risk id or check id
  kind: "sod" | "critical";
  name: string;
  process: string;
  severity: Severity;
  user: string;
  userType: string;
  description: string;
  orgScope: string;
  evidence: EvidenceStep[];
  remediation: string;
  usageNote?: string;
  mitigation?: { control: string; owner: string; reviewDate: string | null; status: "active" | "expired" };
  residualSeverity: Severity | "mitigated";
}
export interface AnalysisResult {
  tool: string;
  version: string;
  asOf: string;
  sid: string;
  ruleset: { name: string; version: string; risks: number; functions: number };
  sources: SourceInfo[];
  warnings: string[];
  summary: {
    usersAnalysed: number;
    usersWithFindings: number;
    sodFindings: number;
    criticalFindings: number;
    unmitigated: Record<Severity, number>;
    mitigated: number;
    expiredControls: number;
    verdict: string;
  };
  heatmap: { process: string; critical: number; high: number; medium: number; low: number; total: number }[];
  userRanking: { user: string; findings: number; worst: Severity; processes: string[] }[];
  findings: Finding[];
  exitCode: number;
}
