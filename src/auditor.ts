import { performance } from "node:perf_hooks";
import { parseSqlSources } from "./parser.ts";
import { resolveProfile } from "./profiles.ts";
import type {
  AuditFinding,
  AuditReport,
  ParsedSchema,
  PolicyProfile,
  RuleMetadata,
  Severity,
  SqlSourceInput,
} from "./types.ts";

export const ROWFENCE_VERSION = "1.0.0";

export const SENSITIVE_TABLES = new Set([
  "users",
  "profiles",
  "payments",
  "invoices",
  "orders",
  "api_keys",
  "secrets",
  "messages",
  "subscriptions",
]);

export const RLS_INDEXABLE_COLUMNS = new Set([
  "tenant_id",
  "user_id",
  "org_id",
  "organization_id",
  "owner_id",
  "workspace_id",
  "account_id",
]);

export const RULE_CATALOG: Record<string, RuleMetadata> = {
  "RF-RLS-001": {
    id: "RF-RLS-001",
    severity: "CRITICAL",
    cwe: "CWE-862",
    category: "RLS",
    title: "Public-schema table missing ENABLE ROW LEVEL SECURITY",
    remediation:
      "Execute ALTER TABLE <schema>.<table> ENABLE ROW LEVEL SECURITY; and define least-privilege TO authenticated policies before exposing via PostgREST/Supabase.",
  },
  "RF-RLS-002": {
    id: "RF-RLS-002",
    severity: "CRITICAL",
    cwe: "CWE-284",
    category: "RLS",
    title: "Blanket USING (true) or WITH CHECK (true) on permissive policy",
    remediation:
      "Replace tautological USING (true) / WITH CHECK (true) with an explicit tenant or user ownership predicate (e.g. (SELECT auth.uid()) = user_id or org_id = ((auth.jwt() -> 'app_metadata' ->> 'org_id')::uuid)).",
  },
  "RF-RLS-003": {
    id: "RF-RLS-003",
    severity: "CRITICAL",
    cwe: "CWE-639",
    category: "RLS",
    title: "Policy trusts user-modifiable user_metadata / raw_user_meta_data",
    remediation:
      "Never authorize on auth.jwt() -> 'user_metadata' or raw_user_meta_data (users can overwrite it via supabase.auth.updateUser). Use auth.jwt() -> 'app_metadata' or a server-managed membership table instead.",
  },
  "RF-RLS-004": {
    id: "RF-RLS-004",
    severity: "CRITICAL",
    cwe: "CWE-426",
    category: "RLS",
    title: "SECURITY DEFINER function missing explicit SET search_path = ''",
    remediation:
      "Add SET search_path = '' (or SET search_path = pg_catalog) to every SECURITY DEFINER function and schema-qualify all table references inside the function body to prevent search_path hijacking.",
  },
  "RF-RLS-005": {
    id: "RF-RLS-005",
    severity: "HIGH",
    cwe: "CWE-285",
    category: "RLS",
    title: "Policy omits TO <role> (defaults to PUBLIC/anon) or grants anon writes",
    remediation:
      "Explicitly specify TO authenticated on internal application policies and prohibit INSERT/UPDATE/DELETE/ALL policies targeting anon or PUBLIC.",
  },
  "RF-RLS-006": {
    id: "RF-RLS-006",
    severity: "HIGH",
    cwe: "CWE-639",
    category: "RLS",
    title: "UPDATE or ALL policy defines USING (...) without WITH CHECK (...)",
    remediation:
      "Add an explicit WITH CHECK (...) predicate matching tenant/owner invariants on every FOR UPDATE and FOR ALL policy to block cross-tenant ownership hijacking.",
  },
  "RF-RLS-007": {
    id: "RF-RLS-007",
    severity: "HIGH",
    cwe: "CWE-276",
    category: "RLS",
    title: "Excessive GRANT to anon or PUBLIC on sensitive table",
    remediation:
      "Execute REVOKE ALL ON TABLE <schema>.<table> FROM anon, PUBLIC; and grant only least-privilege access to authenticated with strict RLS enforcement.",
  },
  "RF-RLS-008": {
    id: "RF-RLS-008",
    severity: "MEDIUM",
    cwe: "CWE-863",
    category: "RLS",
    title: "Missing FORCE ROW LEVEL SECURITY or unscoped storage.objects policy",
    remediation:
      "Apply ALTER TABLE <schema>.<table> FORCE ROW LEVEL SECURITY; on regulated multi-tenant tables, and scope storage.objects policies with (storage.foldername(name))[1] = (SELECT auth.uid())::text.",
  },
  "RF-MIG-001": {
    id: "RF-MIG-001",
    severity: "HIGH",
    cwe: "CWE-662",
    category: "MIGRATION",
    title: "CREATE INDEX without CONCURRENTLY acquires production write lock",
    remediation:
      "Use CREATE INDEX CONCURRENTLY (or CREATE UNIQUE INDEX CONCURRENTLY) outside an explicit transaction block to avoid blocking concurrent writes.",
  },
  "RF-MIG-002": {
    id: "RF-MIG-002",
    severity: "HIGH",
    cwe: "CWE-662",
    category: "MIGRATION",
    title: "ALTER TABLE ADD COLUMN NOT NULL without DEFAULT breaks rolling deploys",
    remediation:
      "Add a non-volatile DEFAULT value, or use expand-and-contract (add nullable column, backfill in batches, add NOT VALID check constraint, then VALIDATE CONSTRAINT).",
  },
  "RF-MIG-003": {
    id: "RF-MIG-003",
    severity: "HIGH",
    cwe: "CWE-404",
    category: "MIGRATION",
    title: "Destructive DROP TABLE, DROP COLUMN, or TRUNCATE without explicit guard",
    remediation:
      "Verify data backup & dual-read cutover, then place a `-- rowfence-allow-destructive` comment directly above the intentional destructive DDL statement.",
  },
  "RF-MIG-004": {
    id: "RF-MIG-004",
    severity: "MEDIUM",
    cwe: "CWE-400",
    category: "MIGRATION",
    title: "RLS predicate column lacks matching index (sequential-scan cliff)",
    remediation:
      "Create a concurrent B-tree index (CREATE INDEX CONCURRENTLY idx_<table>_<col> ON <schema>.<table> (<col>);) for every tenant/owner column referenced inside RLS USING (...) expressions.",
  },
};

export function isBlanketTautology(expr: string | null): boolean {
  if (!expr) return false;
  let cleaned = expr.trim().toLowerCase();
  while (cleaned.startsWith("(") && cleaned.endsWith(")")) {
    cleaned = cleaned.slice(1, -1).trim();
  }
  const compact = cleaned.replace(/\s+/g, "");
  return (
    compact === "true" ||
    compact === "'t'::boolean" ||
    compact === "1=1" ||
    compact === "true=true" ||
    compact === "notfalse"
  );
}

export function usesUserMetadata(expr: string | null): boolean {
  if (!expr) return false;
  const lower = expr.toLowerCase();
  return lower.includes("user_metadata") || lower.includes("raw_user_meta_data");
}

export function hasStoragePathOrOwnerScope(expr: string | null): boolean {
  if (!expr) return false;
  const lower = expr.toLowerCase();
  return (
    lower.includes("storage.foldername") ||
    lower.includes("auth.uid") ||
    lower.includes("owner_id") ||
    /\bowner\s*=/.test(lower)
  );
}

export function extractReferencedRlsColumns(expr: string | null): string[] {
  if (!expr) return [];
  const lower = expr.toLowerCase();
  const found: string[] = [];
  for (const col of RLS_INDEXABLE_COLUMNS) {
    // Boundary scan without complex regex
    let idx = lower.indexOf(col);
    while (idx !== -1) {
      const before = idx > 0 ? lower.charCodeAt(idx - 1) : 32;
      const after = idx + col.length < lower.length ? lower.charCodeAt(idx + col.length) : 32;
      const isIdentChar = (c: number): boolean =>
        (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95;
      // Ignore string literals like 'tenant_id' or 'org_id' (preceded and followed by ')
      const isQuotedKey = before === 39 && after === 39;
      if (!isIdentChar(before) && !isIdentChar(after) && !isQuotedKey) {
        if (!found.includes(col)) found.push(col);
        break;
      }
      idx = lower.indexOf(col, idx + col.length);
    }
  }
  return found;
}

const SEVERITY_ORDER: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

export function auditParsedSchema(
  parsed: ParsedSchema,
  profileOrName?: string | PolicyProfile,
): AuditReport {
  const t0 = performance.now();
  const profile = resolveProfile(profileOrName);
  const disabled = new Set(profile.disabledRules);
  const findings: AuditFinding[] = [];

  const pushFinding = (
    ruleId: string,
    message: string,
    loc: { file: string; line: number; column: number; snippet: string; table?: string; objectName?: string },
  ): void => {
    if (disabled.has(ruleId)) return;
    const meta = RULE_CATALOG[ruleId];
    if (!meta) return;
    findings.push({
      ruleId: meta.id,
      severity: meta.severity,
      cwe: meta.cwe,
      category: meta.category,
      title: meta.title,
      message,
      remediation: meta.remediation,
      file: loc.file,
      line: loc.line,
      column: loc.column,
      snippet: loc.snippet,
      table: loc.table,
      objectName: loc.objectName,
    });
  };

  const activePolicies = parsed.policies.filter((p) => !p.dropped);
  const activeGrants = parsed.grants.filter((g) => !g.revoked);

  // Build indexed columns map & O(1) table lookup map
  const tableByKey = new Map(parsed.tables.map((t) => [t.key, t]));
  const indexedByTable = new Map<string, Set<string>>();
  for (const tbl of parsed.tables) {
    const set = new Set<string>(tbl.inlineIndexedColumns);
    indexedByTable.set(tbl.key, set);
  }
  for (const idx of parsed.indexes) {
    let set = indexedByTable.get(idx.tableKey);
    if (!set) {
      set = new Set<string>();
      indexedByTable.set(idx.tableKey, set);
    }
    if (idx.columns.length > 0) {
      // Leading column of B-tree index supports equality lookups in RLS
      set.add(idx.columns[0]);
    }
  }

  // RF-RLS-001 & RF-RLS-008 (FORCE RLS)
  for (const tbl of parsed.tables) {
    if (tbl.temporary) continue;
    if (tbl.schema === "public" && tbl.createdExplicitly && !tbl.rlsEnabled) {
      pushFinding(
        "RF-RLS-001",
        `Table ${tbl.key} in public schema ${tbl.rlsDisabledExplicitly ? "explicitly disables" : "is missing"} ENABLE ROW LEVEL SECURITY.`,
        {
          file: tbl.file,
          line: tbl.line,
          column: tbl.column,
          snippet: tbl.snippet,
          table: tbl.key,
        },
      );
    }

    const isMultiTenantOrSensitive =
      tbl.columns.some((c) => c.isTenantOrOwner) || SENSITIVE_TABLES.has(tbl.name);
    if (
      tbl.schema === "public" &&
      tbl.createdExplicitly &&
      tbl.rlsEnabled &&
      !tbl.rlsForced &&
      isMultiTenantOrSensitive
    ) {
      pushFinding(
        "RF-RLS-008",
        `Multi-tenant/sensitive table ${tbl.key} has RLS enabled but is missing FORCE ROW LEVEL SECURITY (table owner roles bypass RLS).`,
        {
          file: tbl.file,
          line: tbl.line,
          column: tbl.column,
          snippet: tbl.snippet,
          table: tbl.key,
        },
      );
    }
  }

  // Policy rules: RF-RLS-002, RF-RLS-003, RF-RLS-005, RF-RLS-006, RF-RLS-008 (storage.objects), RF-MIG-004
  const reportedMissingIndex = new Set<string>();

  for (const pol of activePolicies) {
    const targetsExternalRoles = pol.roles.some(
      (r) => r === "anon" || r === "public" || r === "authenticated",
    );

    // RF-RLS-002: Blanket USING (true) or WITH CHECK (true)
    if (
      pol.permissive &&
      targetsExternalRoles &&
      (isBlanketTautology(pol.usingExpr) || isBlanketTautology(pol.withCheckExpr))
    ) {
      const clause = isBlanketTautology(pol.usingExpr) ? "USING (true)" : "WITH CHECK (true)";
      pushFinding(
        "RF-RLS-002",
        `Permissive policy "${pol.name}" on ${pol.tableKey} uses blanket ${clause} for role(s) [${pol.roles.join(", ")}], exposing all rows across tenants.`,
        {
          file: pol.file,
          line: pol.line,
          column: pol.column,
          snippet: pol.snippet,
          table: pol.tableKey,
          objectName: pol.name,
        },
      );
    }

    // RF-RLS-003: user_metadata / raw_user_meta_data trust
    if (usesUserMetadata(pol.usingExpr) || usesUserMetadata(pol.withCheckExpr)) {
      pushFinding(
        "RF-RLS-003",
        `Policy "${pol.name}" on ${pol.tableKey} trusts user-modifiable user_metadata / raw_user_meta_data claims for authorization.`,
        {
          file: pol.file,
          line: pol.line,
          column: pol.column,
          snippet: pol.snippet,
          table: pol.tableKey,
          objectName: pol.name,
        },
      );
    }

    // RF-RLS-005: Missing TO <role> or explicit write grant to anon
    const grantsAnonWrite =
      (pol.roles.includes("anon") || (pol.explicitRoles && pol.roles.includes("public"))) &&
      (pol.command === "INSERT" ||
        pol.command === "UPDATE" ||
        pol.command === "DELETE" ||
        pol.command === "ALL");
    if (!pol.explicitRoles) {
      pushFinding(
        "RF-RLS-005",
        `Policy "${pol.name}" on ${pol.tableKey} omits TO <role> and implicitly defaults to PUBLIC (exposing the anon role).`,
        {
          file: pol.file,
          line: pol.line,
          column: pol.column,
          snippet: pol.snippet,
          table: pol.tableKey,
          objectName: pol.name,
        },
      );
    } else if (grantsAnonWrite) {
      pushFinding(
        "RF-RLS-005",
        `Policy "${pol.name}" on ${pol.tableKey} explicitly grants ${pol.command} write access to [${pol.roles.join(", ")}].`,
        {
          file: pol.file,
          line: pol.line,
          column: pol.column,
          snippet: pol.snippet,
          table: pol.tableKey,
          objectName: pol.name,
        },
      );
    }

    // RF-RLS-006: UPDATE or ALL policy with USING (...) but missing WITH CHECK (...)
    if (
      (pol.command === "UPDATE" || pol.command === "ALL") &&
      pol.usingExpr !== null &&
      pol.withCheckExpr === null
    ) {
      pushFinding(
        "RF-RLS-006",
        `${pol.command} policy "${pol.name}" on ${pol.tableKey} defines USING (...) without explicit WITH CHECK (...), risking cross-tenant ownership hijack on UPDATE.`,
        {
          file: pol.file,
          line: pol.line,
          column: pol.column,
          snippet: pol.snippet,
          table: pol.tableKey,
          objectName: pol.name,
        },
      );
    }

    // RF-RLS-008: storage.objects policy missing path/owner scoping
    if (pol.tableKey === "storage.objects" && targetsExternalRoles) {
      const exprToCheck = pol.usingExpr ?? pol.withCheckExpr;
      if (!hasStoragePathOrOwnerScope(exprToCheck)) {
        pushFinding(
          "RF-RLS-008",
          `Supabase Storage policy "${pol.name}" on storage.objects lacks storage.foldername(name) or auth.uid() owner path scoping.`,
          {
            file: pol.file,
            line: pol.line,
            column: pol.column,
            snippet: pol.snippet,
            table: pol.tableKey,
            objectName: pol.name,
          },
        );
      }
    }

    // RF-MIG-004: RLS predicate column missing matching index
    const tbl = tableByKey.get(pol.tableKey);
    if (tbl && tbl.createdExplicitly && pol.usingExpr) {
      const tableCols = new Set(tbl.columns.map((c) => c.name));
      const refCols = extractReferencedRlsColumns(pol.usingExpr).filter((c) => tableCols.has(c));
      const indexed = indexedByTable.get(pol.tableKey) ?? new Set<string>();
      for (const col of refCols) {
        const dedupKey = `${pol.tableKey}.${col}`;
        if (!indexed.has(col) && !reportedMissingIndex.has(dedupKey)) {
          reportedMissingIndex.add(dedupKey);
          pushFinding(
            "RF-MIG-004",
            `Column "${col}" referenced in RLS policy "${pol.name}" on ${pol.tableKey} has no matching CREATE INDEX (sequential scan cliff under RLS).`,
            {
              file: pol.file,
              line: pol.line,
              column: pol.column,
              snippet: pol.snippet,
              table: pol.tableKey,
              objectName: col,
            },
          );
        }
      }
    }
  }

  // RF-RLS-004: SECURITY DEFINER function missing explicit SET search_path = '' / pg_catalog
  for (const fn of parsed.functions) {
    if (fn.securityDefiner && !fn.hasSafeSearchPath) {
      pushFinding(
        "RF-RLS-004",
        `SECURITY DEFINER function ${fn.key}(${fn.argsSignature}) is missing explicit SET search_path = '' (or pg_catalog)${fn.searchPathValue ? ` (found: ${fn.searchPathValue})` : ""}.`,
        {
          file: fn.file,
          line: fn.line,
          column: fn.column,
          snippet: fn.snippet,
          objectName: fn.key,
        },
      );
    }
  }

  // RF-RLS-007: Excessive GRANT to anon or PUBLIC on sensitive tables
  for (const g of activeGrants) {
    const exposedRoles = g.roles.filter((r) => r === "anon" || r === "public");
    if (exposedRoles.length === 0) continue;
    const dangerousPrivs = g.privileges.filter((p) =>
      p === "ALL" || p === "SELECT" || p === "INSERT" || p === "UPDATE" || p === "DELETE",
    );
    if (dangerousPrivs.length === 0) continue;

    if (g.allTablesInSchema && g.schema === "public") {
      pushFinding(
        "RF-RLS-007",
        `GRANT ${dangerousPrivs.join(", ")} ON ALL TABLES IN SCHEMA public TO [${exposedRoles.join(", ")}] exposes sensitive tables directly.`,
        {
          file: g.file,
          line: g.line,
          column: g.column,
          snippet: g.snippet,
          table: "public.*",
        },
      );
    } else if (SENSITIVE_TABLES.has(g.table)) {
      pushFinding(
        "RF-RLS-007",
        `GRANT ${dangerousPrivs.join(", ")} on sensitive table ${g.tableKey} to [${exposedRoles.join(", ")}] violates least privilege.`,
        {
          file: g.file,
          line: g.line,
          column: g.column,
          snippet: g.snippet,
          table: g.tableKey,
        },
      );
    }
  }

  // RF-MIG-001: CREATE INDEX without CONCURRENTLY
  for (const idx of parsed.indexes) {
    if (!idx.concurrently) {
      pushFinding(
        "RF-MIG-001",
        `CREATE ${idx.unique ? "UNIQUE " : ""}INDEX ${idx.name} on ${idx.tableKey} omits CONCURRENTLY and acquires a production write lock.`,
        {
          file: idx.file,
          line: idx.line,
          column: idx.column,
          snippet: idx.snippet,
          table: idx.tableKey,
          objectName: idx.name,
        },
      );
    }
  }

  // RF-MIG-002: ALTER TABLE ADD COLUMN NOT NULL without DEFAULT
  for (const op of parsed.alterAddColumns) {
    if (op.notNull && !op.hasDefault && !op.generated) {
      pushFinding(
        "RF-MIG-002",
        `ALTER TABLE ${op.tableKey} ADD COLUMN ${op.columnName} NOT NULL omits DEFAULT (breaks rolling deploys and fails on populated tables).`,
        {
          file: op.file,
          line: op.line,
          column: op.column,
          snippet: op.snippet,
          table: op.tableKey,
          objectName: op.columnName,
        },
      );
    }
  }

  // RF-MIG-003: Destructive DROP TABLE / DROP COLUMN / TRUNCATE without guard
  for (const op of parsed.destructiveOps) {
    if (!op.hasAllowDestructiveGuard) {
      const desc =
        op.kind === "DROP_COLUMN"
          ? `ALTER TABLE ${op.schema}.${op.table} DROP COLUMN ${op.targetColumn}`
          : `${op.kind.replace("_", " ")} ${op.schema}.${op.table}`;
      pushFinding(
        "RF-MIG-003",
        `Destructive operation "${desc}" lacks explicit \`-- rowfence-allow-destructive\` approval guard.`,
        {
          file: op.file,
          line: op.line,
          column: op.column,
          snippet: op.snippet,
          table: `${op.schema}.${op.table}`,
        },
      );
    }
  }

  // Deterministic sort: severity -> ruleId -> file -> line -> column
  findings.sort((a, b) => {
    const s = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (s !== 0) return s;
    if (a.ruleId !== b.ruleId) return a.ruleId < b.ruleId ? -1 : 1;
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    if (a.line !== b.line) return a.line - b.line;
    return a.column - b.column;
  });

  const summary = {
    total: findings.length,
    critical: findings.filter((f) => f.severity === "CRITICAL").length,
    high: findings.filter((f) => f.severity === "HIGH").length,
    medium: findings.filter((f) => f.severity === "MEDIUM").length,
    low: findings.filter((f) => f.severity === "LOW").length,
    rlsFindings: findings.filter((f) => f.category === "RLS").length,
    migrationFindings: findings.filter((f) => f.category === "MIGRATION").length,
  };

  const failSet = new Set(profile.failOn);
  const hasBlockingSeverity = findings.some((f) => failSet.has(f.severity));
  const exceedsMax =
    typeof profile.maxFindings === "number" && findings.length > profile.maxFindings;
  const blocked = hasBlockingSeverity || exceedsMax;

  return {
    tool: "RowFence",
    version: ROWFENCE_VERSION,
    profile: profile.name,
    verdict: blocked ? "BLOCK" : "PASS",
    exitCode: blocked ? 2 : 0,
    filesScanned: parsed.filesScanned,
    tablesAnalyzed: parsed.tables.filter((t) => !t.temporary).length,
    policiesAnalyzed: activePolicies.length,
    functionsAnalyzed: parsed.functions.length,
    durationMs: Number((parsed.parseDurationMs + (performance.now() - t0)).toFixed(2)),
    summary,
    findings,
  };
}

export function auditSqlSources(
  sources: SqlSourceInput[],
  profileOrName?: string | PolicyProfile,
): AuditReport {
  const parsed = parseSqlSources(sources);
  return auditParsedSchema(parsed, profileOrName);
}

export function auditSql(
  sql: string,
  file = "migration.sql",
  profileOrName?: string | PolicyProfile,
): AuditReport {
  return auditSqlSources([{ file, content: sql }], profileOrName);
}
