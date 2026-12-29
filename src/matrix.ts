import {
  hasStoragePathOrOwnerScope,
  isBlanketTautology,
  ROWFENCE_VERSION,
  SENSITIVE_TABLES,
  usesUserMetadata,
} from "./auditor.ts";
import { parseSql, parseSqlSources } from "./parser.ts";
import type {
  AccessMatrixReport,
  GrantDef,
  MatrixCell,
  MatrixOperation,
  ParsedSchema,
  PersonaId,
  PolicyDef,
  SqlSourceInput,
  TableAccessMatrix,
  TableDef,
} from "./types.ts";

export const PERSONAS: readonly PersonaId[] = [
  "anon",
  "authenticated_tenant_a",
  "authenticated_tenant_b",
  "service_role",
] as const;

export const OPERATIONS: readonly MatrixOperation[] = [
  "SELECT",
  "INSERT",
  "UPDATE",
  "DELETE",
] as const;

function hasStrongTenantPredicate(expr: string | null, tableKey: string): boolean {
  if (!expr) return false;
  if (isBlanketTautology(expr)) return false;
  if (usesUserMetadata(expr)) return false;
  if (tableKey === "storage.objects") {
    return hasStoragePathOrOwnerScope(expr);
  }
  const lower = expr.toLowerCase();
  return (
    lower.includes("auth.uid") ||
    lower.includes("app_metadata") ||
    lower.includes("current_setting") ||
    lower.includes("is_org_member") ||
    lower.includes("is_tenant_member") ||
    lower.includes("has_org_role") ||
    lower.includes("exists") ||
    /\b(tenant_id|org_id|organization_id|workspace_id|account_id|user_id|owner_id|author_id|created_by)\b/.test(
      lower,
    )
  );
}

function policyAppliesToRole(pol: PolicyDef, role: "anon" | "authenticated"): boolean {
  if (!pol.explicitRoles) return true; // defaults to PUBLIC -> includes anon & authenticated
  return pol.roles.includes("public") || pol.roles.includes(role);
}

function policyAppliesToOp(pol: PolicyDef, op: MatrixOperation): boolean {
  return pol.command === "ALL" || pol.command === op;
}

function hasExplicitGrant(
  grants: GrantDef[],
  table: TableDef,
  role: "anon" | "authenticated",
  op: MatrixOperation,
): boolean {
  return grants.some((g) => {
    if (g.revoked) return false;
    const matchesTable =
      g.tableKey === table.key || (g.allTablesInSchema && g.schema === table.schema);
    if (!matchesTable) return false;
    const matchesRole = g.roles.includes(role) || g.roles.includes("public");
    if (!matchesRole) return false;
    return g.privileges.includes("ALL") || g.privileges.includes(op);
  });
}

function evaluateClauseRisk(
  pol: PolicyDef,
  op: MatrixOperation,
  tableKey: string,
): { leak: boolean; reason: string } {
  const checkExpr = op === "INSERT" ? pol.withCheckExpr : pol.usingExpr;
  if (isBlanketTautology(pol.usingExpr) && op !== "INSERT") {
    return { leak: true, reason: `Policy "${pol.name}" uses blanket USING (true)` };
  }
  if (isBlanketTautology(pol.withCheckExpr) && (op === "INSERT" || op === "UPDATE")) {
    return { leak: true, reason: `Policy "${pol.name}" uses blanket WITH CHECK (true)` };
  }
  if (usesUserMetadata(pol.usingExpr) || usesUserMetadata(pol.withCheckExpr)) {
    return {
      leak: true,
      reason: `Policy "${pol.name}" trusts spoofable user_metadata claims`,
    };
  }
  if (op === "UPDATE" && pol.usingExpr !== null && pol.withCheckExpr === null) {
    return {
      leak: true,
      reason: `Policy "${pol.name}" omits WITH CHECK on UPDATE (cross-tenant ownership hijack risk)`,
    };
  }
  if (!hasStrongTenantPredicate(checkExpr, tableKey)) {
    return {
      leak: true,
      reason: `Policy "${pol.name}" lacks tenant/owner scoping predicate`,
    };
  }
  return { leak: false, reason: `Scoped by policy "${pol.name}"` };
}

function evaluateTableCell(
  table: TableDef,
  policies: PolicyDef[],
  grants: GrantDef[],
  persona: PersonaId,
  op: MatrixOperation,
): MatrixCell {
  const isStorage = table.key === "storage.objects";
  const effectiveRls = isStorage ? true : table.rlsEnabled;

  // 1. RLS disabled completely
  if (!effectiveRls) {
    if (persona === "anon" && hasExplicitGrant(grants, table, "anon", op)) {
      return {
        persona,
        operation: op,
        status: "LEAK_ANON_EXPOSED",
        reason: `RLS disabled and explicit GRANT ${op} to anon/PUBLIC`,
        matchedPolicies: [],
      };
    }
    return {
      persona,
      operation: op,
      status: "BYPASS_RLS_DISABLED",
      reason: `ENABLE ROW LEVEL SECURITY is missing on ${table.key}`,
      matchedPolicies: [],
    };
  }

  // 2. service_role always has BYPASSRLS in Supabase/PostgreSQL
  if (persona === "service_role") {
    return {
      persona,
      operation: op,
      status: "SAFE_SCOPED",
      reason: "service_role holds BYPASSRLS (server-side administrative scope only)",
      matchedPolicies: [],
    };
  }

  const sqlRole = persona === "anon" ? "anon" : "authenticated";
  const matching = policies.filter(
    (p) => !p.dropped && policyAppliesToRole(p, sqlRole) && policyAppliesToOp(p, op),
  );
  const permissive = matching.filter((p) => p.permissive);
  const restrictive = matching.filter((p) => !p.permissive);
  const matchedNames = matching.map((p) => p.name);

  // 3. anon persona
  if (persona === "anon") {
    const anonGrantedSensitive =
      SENSITIVE_TABLES.has(table.name) && hasExplicitGrant(grants, table, "anon", op);

    if (permissive.length === 0) {
      if (anonGrantedSensitive) {
        return {
          persona,
          operation: op,
          status: "LEAK_ANON_EXPOSED",
          reason: `Explicit GRANT ${op} to anon/PUBLIC on sensitive table ${table.key}`,
          matchedPolicies: [],
        };
      }
      return {
        persona,
        operation: op,
        status: "SAFE_DENIED",
        reason: "No permissive policy targets anon; default-deny enforced by RLS",
        matchedPolicies: [],
      };
    }

    // Any permissive policy exposing anon (especially omitting TO or write op or tautology)
    const anonRisks = permissive.map((p) => {
      if (!p.explicitRoles) {
        return `Policy "${p.name}" omits TO <role> (exposes PUBLIC/anon)`;
      }
      if (op !== "SELECT") {
        return `Policy "${p.name}" permits anon ${op} write access`;
      }
      const evalRes = evaluateClauseRisk(p, op, table.key);
      if (evalRes.leak) return evalRes.reason;
      return `Policy "${p.name}" explicitly exposes ${op} to anon`;
    });

    const restrictiveBlocksAll = restrictive.some((r) =>
      hasStrongTenantPredicate(op === "INSERT" ? r.withCheckExpr : r.usingExpr, table.key),
    );
    if (restrictiveBlocksAll && !anonGrantedSensitive && op === "SELECT") {
      return {
        persona,
        operation: op,
        status: "SAFE_DENIED",
        reason: "Restrictive policy enforces authenticated ownership",
        matchedPolicies: matchedNames,
      };
    }

    return {
      persona,
      operation: op,
      status: "LEAK_ANON_EXPOSED",
      reason: anonRisks[0],
      matchedPolicies: matchedNames,
    };
  }

  // 4. authenticated_tenant_a vs authenticated_tenant_b
  if (permissive.length === 0) {
    return {
      persona,
      operation: op,
      status: "SAFE_DENIED",
      reason: "Default-deny: no permissive policy grants this operation",
      matchedPolicies: [],
    };
  }

  // Restrictive policies must ALL pass — if a restrictive policy enforces strong tenant isolation,
  // it can constrain permissive tautologies on Tenant B.
  const restrictiveStronglyScoped = restrictive.some((r) => {
    const res = evaluateClauseRisk(r, op, table.key);
    return !res.leak;
  });

  const permissiveEvaluations = permissive.map((p) => ({
    policy: p,
    evalRes: evaluateClauseRisk(p, op, table.key),
  }));
  const leaky = permissiveEvaluations.find((e) => e.evalRes.leak);

  if (persona === "authenticated_tenant_a") {
    if (leaky && !restrictiveStronglyScoped) {
      return {
        persona,
        operation: op,
        status: "LEAK_CROSS_TENANT",
        reason: `${leaky.evalRes.reason} (Tenant A operates without isolation guardrails)`,
        matchedPolicies: matchedNames,
      };
    }
    return {
      persona,
      operation: op,
      status: "SAFE_SCOPED",
      reason: `Tenant A authorized via scoped policy (${matchedNames.join(", ")})`,
      matchedPolicies: matchedNames,
    };
  }

  // authenticated_tenant_b attempting to read/mutate Tenant A's row!
  if (leaky && !restrictiveStronglyScoped) {
    return {
      persona,
      operation: op,
      status: "LEAK_CROSS_TENANT",
      reason: `Tenant B can ${op} Tenant A rows: ${leaky.evalRes.reason}`,
      matchedPolicies: matchedNames,
    };
  }

  return {
    persona,
    operation: op,
    status: "SAFE_DENIED",
    reason: `Tenant B blocked by tenant-scoped policy (${matchedNames.join(", ")})`,
    matchedPolicies: matchedNames,
  };
}

function scoreToGrade(score: number): "A" | "B" | "C" | "D" | "F" {
  if (score >= 95) return "A";
  if (score >= 85) return "B";
  if (score >= 70) return "C";
  if (score >= 50) return "D";
  return "F";
}

export function simulateAccessMatrixFromSchema(parsed: ParsedSchema): AccessMatrixReport {
  const activeTables = parsed.tables.filter((t) => !t.temporary);
  const tableMatrices: TableAccessMatrix[] = [];
  const notes: string[] = [];

  let totalCriticalCells = 0;
  let safeCriticalCells = 0;
  let leakCells = 0;
  let bypassCells = 0;
  let anonExposedCells = 0;
  let crossTenantCells = 0;

  for (const tbl of activeTables) {
    const tblPolicies = parsed.policies.filter((p) => p.tableKey === tbl.key && !p.dropped);
    const cells: MatrixCell[] = [];
    let safeCount = 0;
    let leakCount = 0;

    for (const persona of PERSONAS) {
      for (const op of OPERATIONS) {
        const cell = evaluateTableCell(tbl, tblPolicies, parsed.grants, persona, op);
        cells.push(cell);
        const isSafe = cell.status === "SAFE_DENIED" || cell.status === "SAFE_SCOPED";
        if (isSafe) {
          safeCount += 1;
        } else {
          leakCount += 1;
        }
        if (persona !== "service_role") {
          totalCriticalCells += 1;
          if (isSafe) {
            safeCriticalCells += 1;
          } else {
            leakCells += 1;
            if (cell.status === "BYPASS_RLS_DISABLED") bypassCells += 1;
            if (cell.status === "LEAK_ANON_EXPOSED") anonExposedCells += 1;
            if (cell.status === "LEAK_CROSS_TENANT") crossTenantCells += 1;
          }
        }
      }
    }

    let tableScore: number;
    if (cells.some((c) => c.status === "BYPASS_RLS_DISABLED")) {
      tableScore = 0;
    } else {
      const tblAnonLeaks = cells.filter(
        (c) => c.persona !== "service_role" && c.status === "LEAK_ANON_EXPOSED",
      ).length;
      const tblCrossLeaks = cells.filter(
        (c) => c.persona !== "service_role" && c.status === "LEAK_CROSS_TENANT",
      ).length;
      const missingForcePenalty =
        tbl.schema === "public" && tbl.rlsEnabled && !tbl.rlsForced && tbl.createdExplicitly ? 5 : 0;
      tableScore = Math.max(0, 100 - tblAnonLeaks * 40 - tblCrossLeaks * 30 - missingForcePenalty);
    }

    if (tbl.schema === "public" && tbl.rlsEnabled && !tbl.rlsForced && tbl.createdExplicitly) {
      notes.push(
        `${tbl.key}: RLS enabled without FORCE ROW LEVEL SECURITY (table owner can bypass policies).`,
      );
    }

    tableMatrices.push({
      tableKey: tbl.key,
      schema: tbl.schema,
      table: tbl.name,
      rlsEnabled: tbl.key === "storage.objects" ? true : tbl.rlsEnabled,
      rlsForced: tbl.rlsForced,
      cells,
      safeCount,
      leakCount,
      tableScore,
    });
  }

  let penalty = 0;
  for (const fn of parsed.functions) {
    if (fn.securityDefiner && !fn.hasSafeSearchPath) {
      penalty += 5;
      notes.push(
        `Function ${fn.key} is SECURITY DEFINER without SET search_path = '' (-5 isolation penalty).`,
      );
    }
  }

  const avgTableScore =
    tableMatrices.length === 0
      ? 100
      : Math.round(
          tableMatrices.reduce((acc, t) => acc + t.tableScore, 0) / tableMatrices.length,
        );
  const isolationScore = Math.max(0, avgTableScore - penalty);

  return {
    tool: "RowFence",
    version: ROWFENCE_VERSION,
    isolationScore,
    grade: scoreToGrade(isolationScore),
    verdict: leakCells === 0 && penalty === 0 ? "PASS" : "BLOCK",
    totalTables: tableMatrices.length,
    totalCellsEvaluated: tableMatrices.length * 16,
    leakCells,
    bypassCells,
    anonExposedCells,
    crossTenantCells,
    tables: tableMatrices,
    notes,
  };
}

export function simulateAccessMatrixSources(sources: SqlSourceInput[]): AccessMatrixReport {
  return simulateAccessMatrixFromSchema(parseSqlSources(sources));
}

export function simulateAccessMatrix(sql: string, file = "migration.sql"): AccessMatrixReport {
  return simulateAccessMatrixFromSchema(parseSql(sql, file));
}
