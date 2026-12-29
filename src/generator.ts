import {
  auditParsedSchema,
  extractReferencedRlsColumns,
  ROWFENCE_VERSION,
  SENSITIVE_TABLES,
} from "./auditor.ts";
import { parseSql, parseSqlSources } from "./parser.ts";
import type {
  GeneratedBundle,
  ParsedSchema,
  SqlSourceInput,
  TableDef,
} from "./types.ts";

const TENANT_A_ID = "11111111-1111-4111-8111-111111111111";
const TENANT_B_ID = "22222222-2222-4222-8222-222222222222";
const USER_A_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const USER_B_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

function inferScopeColumn(table: TableDef): {
  col: string;
  kind: "tenant" | "user" | "storage" | "fallback";
} {
  if (table.key === "storage.objects") {
    return { col: "name", kind: "storage" };
  }
  const colNames = new Set(table.columns.map((c) => c.name));
  for (const c of ["tenant_id", "org_id", "organization_id", "workspace_id", "account_id", "team_id"]) {
    if (colNames.has(c)) return { col: c, kind: "tenant" };
  }
  for (const c of ["user_id", "owner_id", "author_id", "profile_id", "created_by"]) {
    if (colNames.has(c)) return { col: c, kind: "user" };
  }
  if (colNames.has("id")) return { col: "id", kind: "user" };
  return { col: "user_id", kind: "fallback" };
}

function buildScopePredicate(table: TableDef): {
  predicate: string;
  indexColumn: string | null;
  testWhereTenantA: string;
} {
  const scope = inferScopeColumn(table);
  if (scope.kind === "storage") {
    return {
      predicate: "(storage.foldername(name))[1] = (SELECT auth.uid())::text",
      indexColumn: null,
      testWhereTenantA: `(storage.foldername(name))[1] = '${USER_A_ID}'`,
    };
  }
  if (scope.kind === "tenant") {
    return {
      predicate: `${scope.col} = ((auth.jwt() -> 'app_metadata' ->> '${scope.col}')::uuid)`,
      indexColumn: scope.col,
      testWhereTenantA: `${scope.col} = '${TENANT_A_ID}'::uuid`,
    };
  }
  return {
    predicate: `(SELECT auth.uid()) = ${scope.col}`,
    indexColumn: table.columns.some((c) => c.name === scope.col) ? scope.col : null,
    testWhereTenantA: `${scope.col} = '${USER_A_ID}'::uuid`,
  };
}

export function generateRemediationBundleFromSchema(parsed: ParsedSchema): GeneratedBundle {
  const report = auditParsedSchema(parsed, "regulated-soc2");
  const fixLines: string[] = [
    `-- RowFence v${ROWFENCE_VERSION} Hardened Remediation Migration`,
    `-- Generated deterministically (zero external dependencies)`,
    `-- Note: Run CREATE INDEX CONCURRENTLY statements outside an explicit transaction block.`,
    "",
  ];

  const badPolicyNamesByTable = new Map<string, Set<string>>();
  for (const f of report.findings) {
    if (
      (f.ruleId === "RF-RLS-002" ||
        f.ruleId === "RF-RLS-003" ||
        f.ruleId === "RF-RLS-005" ||
        f.ruleId === "RF-RLS-006" ||
        (f.ruleId === "RF-RLS-008" && f.table === "storage.objects")) &&
      f.table &&
      f.objectName
    ) {
      let set = badPolicyNamesByTable.get(f.table);
      if (!set) {
        set = new Set<string>();
        badPolicyNamesByTable.set(f.table, set);
      }
      set.add(f.objectName);
    }
  }

  const tablesNeedingHardening = new Set<string>();
  for (const f of report.findings) {
    if (f.category === "RLS" && f.table && f.table !== "public.*") {
      tablesNeedingHardening.add(f.table);
    }
  }

  // Track already-indexed columns per table
  const indexedByTable = new Map<string, Set<string>>();
  for (const tbl of parsed.tables) {
    indexedByTable.set(tbl.key, new Set<string>(tbl.inlineIndexedColumns));
  }
  for (const idx of parsed.indexes) {
    let set = indexedByTable.get(idx.tableKey);
    if (!set) {
      set = new Set<string>();
      indexedByTable.set(idx.tableKey, set);
    }
    if (idx.columns[0]) set.add(idx.columns[0]);
  }

  let tablesHardened = 0;
  let policiesGenerated = 0;
  let functionsHardened = 0;
  let indexesGenerated = 0;

  // Handle schema-wide anon/PUBLIC grants first
  const activeSchemaGrants = parsed.grants.filter(
    (g) => !g.revoked && g.allTablesInSchema && g.roles.some((r) => r === "anon" || r === "public"),
  );
  for (const g of activeSchemaGrants) {
    fixLines.push(`REVOKE ALL ON ALL TABLES IN SCHEMA ${g.schema} FROM anon, PUBLIC;`);
  }
  if (activeSchemaGrants.length > 0) fixLines.push("");

  for (const tbl of parsed.tables) {
    if (tbl.temporary) continue;
    const needsHardening = tablesNeedingHardening.has(tbl.key);
    const badPolicies = badPolicyNamesByTable.get(tbl.key);
    if (!needsHardening && (!badPolicies || badPolicies.size === 0)) continue;

    tablesHardened += 1;
    fixLines.push(`-- Harden ${tbl.key}`);

    if (tbl.schema === "public") {
      if (!tbl.rlsEnabled) {
        fixLines.push(`ALTER TABLE ${tbl.key} ENABLE ROW LEVEL SECURITY;`);
      }
      if (!tbl.rlsForced) {
        fixLines.push(`ALTER TABLE ${tbl.key} FORCE ROW LEVEL SECURITY;`);
      }
      const hasSensitiveGrant = parsed.grants.some(
        (g) =>
          !g.revoked &&
          g.tableKey === tbl.key &&
          g.roles.some((r) => r === "anon" || r === "public"),
      );
      if (hasSensitiveGrant || SENSITIVE_TABLES.has(tbl.name) || !tbl.rlsEnabled) {
        fixLines.push(`REVOKE ALL ON TABLE ${tbl.key} FROM anon, PUBLIC;`);
      }
    }

    if (badPolicies && badPolicies.size > 0) {
      for (const polName of Array.from(badPolicies).sort()) {
        fixLines.push(`DROP POLICY IF EXISTS "${polName}" ON ${tbl.key};`);
      }
    }

    const activeCleanPolicies = parsed.policies.filter(
      (p) => !p.dropped && p.tableKey === tbl.key && !(badPolicies?.has(p.name) ?? false),
    );
    const scope = buildScopePredicate(tbl);

    if (activeCleanPolicies.length === 0 || (badPolicies && badPolicies.size > 0)) {
      const safeSlug = tbl.key.replace(".", "_");
      fixLines.push(
        `CREATE POLICY "rf_${safeSlug}_select"`,
        `  ON ${tbl.key}`,
        `  FOR SELECT`,
        `  TO authenticated`,
        `  USING (${scope.predicate});`,
        "",
        `CREATE POLICY "rf_${safeSlug}_insert"`,
        `  ON ${tbl.key}`,
        `  FOR INSERT`,
        `  TO authenticated`,
        `  WITH CHECK (${scope.predicate});`,
        "",
        `CREATE POLICY "rf_${safeSlug}_update"`,
        `  ON ${tbl.key}`,
        `  FOR UPDATE`,
        `  TO authenticated`,
        `  USING (${scope.predicate})`,
        `  WITH CHECK (${scope.predicate});`,
        "",
        `CREATE POLICY "rf_${safeSlug}_delete"`,
        `  ON ${tbl.key}`,
        `  FOR DELETE`,
        `  TO authenticated`,
        `  USING (${scope.predicate});`,
      );
      policiesGenerated += 4;
    }

    fixLines.push("");
  }

  // Harden SECURITY DEFINER functions missing safe search_path
  for (const fn of parsed.functions) {
    if (fn.securityDefiner && !fn.hasSafeSearchPath) {
      functionsHardened += 1;
      fixLines.push(
        `-- Lock down SECURITY DEFINER search_path for ${fn.key}`,
        `ALTER FUNCTION ${fn.key}(${fn.argsSignature}) SET search_path = '';`,
        "",
      );
    }
  }

  // Generate CONCURRENT indexes for unindexed RLS predicate columns
  const emittedIndexes = new Set<string>();
  const ensureIndexLine = (tableKey: string, tableName: string, col: string): void => {
    const key = `${tableKey}.${col}`;
    if (emittedIndexes.has(key)) return;
    const existing = indexedByTable.get(tableKey);
    if (existing?.has(col)) return;
    emittedIndexes.add(key);
    indexesGenerated += 1;
    fixLines.push(
      `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_${tableName}_${col} ON ${tableKey} (${col});`,
    );
  };

  for (const f of report.findings) {
    if (f.ruleId === "RF-MIG-004" && f.table && f.objectName) {
      const tableName = f.table.split(".")[1] ?? f.table;
      ensureIndexLine(f.table, tableName, f.objectName);
    }
  }
  for (const tbl of parsed.tables) {
    if (tbl.temporary || tbl.schema !== "public") continue;
    if (tablesNeedingHardening.has(tbl.key)) {
      const scope = buildScopePredicate(tbl);
      if (scope.indexColumn) {
        ensureIndexLine(tbl.key, tbl.name, scope.indexColumn);
      }
    }
    for (const pol of parsed.policies) {
      if (!pol.dropped && pol.tableKey === tbl.key && pol.usingExpr) {
        for (const col of extractReferencedRlsColumns(pol.usingExpr)) {
          if (tbl.columns.some((c) => c.name === col)) {
            ensureIndexLine(tbl.key, tbl.name, col);
          }
        }
      }
    }
  }

  if (indexesGenerated > 0) {
    fixLines.push("");
  }

  if (
    tablesHardened === 0 &&
    policiesGenerated === 0 &&
    functionsHardened === 0 &&
    indexesGenerated === 0
  ) {
    fixLines.push("-- Schema already meets RowFence RLS hardening baseline. No changes required.");
  }

  // Generate runnable pgTAP RLS isolation test suite
  const publicTables = parsed.tables.filter(
    (t) => !t.temporary && t.schema === "public" && t.createdExplicitly,
  );
  const assertionsPerTable = 4; // RLS enabled, FORCE RLS enabled, anon is_empty, Tenant B cross-tenant is_empty
  const planCount = Math.max(1, publicTables.length * assertionsPerTable);

  const pgtapLines: string[] = [
    `-- RowFence v${ROWFENCE_VERSION} Auto-Generated pgTAP Multi-Tenant RLS Test Suite`,
    `-- Run with: supabase test db  OR  pg_prove tests/rls_isolation.pgtap.sql`,
    `-- Requires pgTAP extension (CREATE EXTENSION IF NOT EXISTS pgtap;)`,
    "",
    "BEGIN;",
    `SELECT plan(${planCount});`,
    "",
  ];

  if (publicTables.length === 0) {
    pgtapLines.push(
      `SELECT pass('No public-schema CREATE TABLE definitions found in input SQL');`,
      "",
    );
  } else {
    for (const tbl of publicTables) {
      const scope = buildScopePredicate(tbl);
      pgtapLines.push(
        `-- =========================================================================`,
        `-- Table: ${tbl.key}`,
        `-- =========================================================================`,
        `SELECT ok(`,
        `  (SELECT c.relrowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = '${tbl.schema}' AND c.relname = '${tbl.name}'),`,
        `  '${tbl.key} has ENABLE ROW LEVEL SECURITY'`,
        `);`,
        "",
        `SELECT ok(`,
        `  (SELECT c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = '${tbl.schema}' AND c.relname = '${tbl.name}'),`,
        `  '${tbl.key} has FORCE ROW LEVEL SECURITY'`,
        `);`,
        "",
        `-- Persona 1: anon must read zero rows`,
        `SET LOCAL ROLE anon;`,
        `SELECT is_empty(`,
        `  'SELECT 1 FROM ${tbl.key} LIMIT 1',`,
        `  'anon role cannot read rows from ${tbl.key}'`,
        `);`,
        `RESET ROLE;`,
        "",
        `-- Persona 2: authenticated Tenant B must read zero Tenant A rows`,
        `SET LOCAL ROLE authenticated;`,
        `SELECT set_config(`,
        `  'request.jwt.claims',`,
        `  json_build_object(`,
        `    'sub', '${USER_B_ID}',`,
        `    'role', 'authenticated',`,
        `    'app_metadata', json_build_object('tenant_id', '${TENANT_B_ID}', 'org_id', '${TENANT_B_ID}')`,
        `  )::text,`,
        `  true`,
        `);`,
        `SELECT is_empty(`,
        `  $$SELECT 1 FROM ${tbl.key} WHERE ${scope.testWhereTenantA} LIMIT 1$$,`,
        `  'Tenant B cannot read Tenant A rows in ${tbl.key}'`,
        `);`,
        `RESET ROLE;`,
        "",
      );
    }
  }

  pgtapLines.push("SELECT * FROM finish();", "ROLLBACK;", "");

  return {
    tool: "RowFence",
    version: ROWFENCE_VERSION,
    fixSql: `${fixLines.join("\n").trimEnd()}\n`,
    pgtapSql: `${pgtapLines.join("\n").trimEnd()}\n`,
    tablesHardened,
    policiesGenerated,
    functionsHardened,
    indexesGenerated,
    pgtapPlanCount: planCount,
  };
}

export function generateRemediationBundleSources(sources: SqlSourceInput[]): GeneratedBundle {
  return generateRemediationBundleFromSchema(parseSqlSources(sources));
}

export function generateRemediationBundle(sql: string, file = "migration.sql"): GeneratedBundle {
  return generateRemediationBundleFromSchema(parseSql(sql, file));
}
