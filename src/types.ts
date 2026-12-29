export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type PolicyCommand = "ALL" | "SELECT" | "INSERT" | "UPDATE" | "DELETE";

export type PersonaId =
  | "anon"
  | "authenticated_tenant_a"
  | "authenticated_tenant_b"
  | "service_role";

export type MatrixOperation = "SELECT" | "INSERT" | "UPDATE" | "DELETE";

export type MatrixCellStatus =
  | "SAFE_DENIED"
  | "SAFE_SCOPED"
  | "LEAK_CROSS_TENANT"
  | "LEAK_ANON_EXPOSED"
  | "BYPASS_RLS_DISABLED";

export interface SqlToken {
  type: "WORD" | "IDENT" | "STRING" | "DOLLAR_STRING" | "NUMBER" | "OP" | "PUNCT";
  value: string;
  upper: string;
  line: number;
  column: number;
  quoted?: boolean;
}

export interface SqlComment {
  text: string;
  line: number;
  endLine: number;
  column: number;
}

export interface ColumnDef {
  name: string;
  dataType: string;
  notNull: boolean;
  hasDefault: boolean;
  generated: boolean;
  primaryKey: boolean;
  unique: boolean;
  references?: string;
  isTenantOrOwner: boolean;
  line: number;
  column: number;
}

export interface TableDef {
  key: string; // schema.table lowercase
  schema: string;
  name: string;
  temporary: boolean;
  createdExplicitly: boolean;
  rlsEnabled: boolean;
  rlsForced: boolean;
  rlsDisabledExplicitly: boolean;
  columns: ColumnDef[];
  inlineIndexedColumns: string[];
  file: string;
  line: number;
  column: number;
  snippet: string;
}

export interface PolicyDef {
  name: string;
  schema: string;
  table: string;
  tableKey: string;
  permissive: boolean;
  command: PolicyCommand;
  roles: string[];
  explicitRoles: boolean;
  usingExpr: string | null;
  withCheckExpr: string | null;
  dropped: boolean;
  file: string;
  line: number;
  column: number;
  snippet: string;
}

export interface FunctionDef {
  key: string;
  schema: string;
  name: string;
  argsSignature: string;
  securityDefiner: boolean;
  hasSafeSearchPath: boolean;
  searchPathValue: string | null;
  file: string;
  line: number;
  column: number;
  snippet: string;
}

export interface GrantDef {
  privileges: string[];
  schema: string;
  table: string;
  tableKey: string;
  allTablesInSchema: boolean;
  roles: string[];
  revoked: boolean;
  file: string;
  line: number;
  column: number;
  snippet: string;
}

export interface IndexDef {
  name: string;
  schema: string;
  table: string;
  tableKey: string;
  unique: boolean;
  concurrently: boolean;
  columns: string[];
  file: string;
  line: number;
  column: number;
  snippet: string;
}

export interface AlterAddColumnOp {
  schema: string;
  table: string;
  tableKey: string;
  columnName: string;
  dataType: string;
  notNull: boolean;
  hasDefault: boolean;
  generated: boolean;
  file: string;
  line: number;
  column: number;
  snippet: string;
}

export interface DestructiveOp {
  kind: "DROP_TABLE" | "DROP_COLUMN" | "TRUNCATE";
  schema: string;
  table: string;
  targetColumn?: string;
  hasAllowDestructiveGuard: boolean;
  file: string;
  line: number;
  column: number;
  snippet: string;
}

export interface ParsedSchema {
  filesScanned: number;
  statementCount: number;
  tokenCount: number;
  tables: TableDef[];
  policies: PolicyDef[];
  functions: FunctionDef[];
  grants: GrantDef[];
  indexes: IndexDef[];
  alterAddColumns: AlterAddColumnOp[];
  destructiveOps: DestructiveOp[];
  parseDurationMs: number;
}

export interface RuleMetadata {
  id: string;
  severity: Severity;
  cwe: string;
  category: "RLS" | "MIGRATION";
  title: string;
  remediation: string;
}

export interface AuditFinding {
  ruleId: string;
  severity: Severity;
  cwe: string;
  category: "RLS" | "MIGRATION";
  title: string;
  message: string;
  remediation: string;
  file: string;
  line: number;
  column: number;
  snippet: string;
  table?: string;
  objectName?: string;
}

export interface PolicyProfile {
  name: string;
  description: string;
  failOn: Severity[];
  maxFindings?: number;
  disabledRules: string[];
  complianceFrameworks: string[];
}

export interface AuditSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  rlsFindings: number;
  migrationFindings: number;
}

export interface AuditReport {
  tool: "RowFence";
  version: string;
  profile: string;
  verdict: "PASS" | "BLOCK";
  exitCode: 0 | 2;
  filesScanned: number;
  tablesAnalyzed: number;
  policiesAnalyzed: number;
  functionsAnalyzed: number;
  durationMs: number;
  summary: AuditSummary;
  findings: AuditFinding[];
}

export interface MatrixCell {
  persona: PersonaId;
  operation: MatrixOperation;
  status: MatrixCellStatus;
  reason: string;
  matchedPolicies: string[];
}

export interface TableAccessMatrix {
  tableKey: string;
  schema: string;
  table: string;
  rlsEnabled: boolean;
  rlsForced: boolean;
  cells: MatrixCell[];
  safeCount: number;
  leakCount: number;
  tableScore: number;
}

export interface AccessMatrixReport {
  tool: "RowFence";
  version: string;
  isolationScore: number;
  grade: "A" | "B" | "C" | "D" | "F";
  verdict: "PASS" | "BLOCK";
  totalTables: number;
  totalCellsEvaluated: number;
  leakCells: number;
  bypassCells: number;
  anonExposedCells: number;
  crossTenantCells: number;
  tables: TableAccessMatrix[];
  notes: string[];
}

export interface GeneratedBundle {
  tool: "RowFence";
  version: string;
  fixSql: string;
  pgtapSql: string;
  tablesHardened: number;
  policiesGenerated: number;
  functionsHardened: number;
  indexesGenerated: number;
  pgtapPlanCount: number;
}

export interface SqlSourceInput {
  file: string;
  content: string;
}
