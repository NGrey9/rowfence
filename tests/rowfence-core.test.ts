import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { performance } from "node:perf_hooks";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  auditSql,
  escapeCsvCell,
  exportReportToCsv,
  exportReportToJson,
  exportReportToMarkdown,
  exportReportToSarif,
  parseSql,
  tokenizeSql,
} from "../src/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = join(__dirname, "..", "fixtures");

describe("RowFence O(n) SQL Lexer & Schema Parser", () => {
  it("strips -- line comments, nested /* ... */ block comments, and $tag$...$tag$ dollar-quoted bodies", () => {
    const sql = `
      -- CREATE TABLE public.fake_from_line_comment (id int);
      /* outer comment
         /* nested CREATE TABLE public.fake_from_nested_comment (id int); */
         still inside outer comment
      */
      CREATE OR REPLACE FUNCTION public.safe_helper(p_id uuid)
      RETURNS boolean
      LANGUAGE plpgsql
      SECURITY DEFINER
      SET search_path = ''
      AS $body$
      BEGIN
        -- Inside dollar-quoted string: must NOT parse as top-level table or policy!
        CREATE TABLE public.fake_inside_dollar_quote (id uuid);
        CREATE POLICY "fake_pol" ON public.fake_inside_dollar_quote USING (true);
        RETURN true;
      END;
      $body$;

      CREATE TABLE public.orders (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        total_cents integer NOT NULL DEFAULT 0
      );
      ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
    `;
    const parsed = parseSql(sql, "comments.sql");
    assert.equal(parsed.tables.length, 1);
    assert.equal(parsed.tables[0].key, "public.orders");
    assert.equal(parsed.tables[0].rlsEnabled, true);
    assert.equal(parsed.tables[0].rlsForced, true);
    assert.equal(parsed.policies.length, 0);
    assert.equal(parsed.functions.length, 1);
    assert.equal(parsed.functions[0].securityDefiner, true);
    assert.equal(parsed.functions[0].hasSafeSearchPath, true);
  });

  it("handles 120,000-character adversarial SQL in strictly linear O(n) time (<50ms)", () => {
    const blocks: string[] = [];
    for (let i = 0; i < 300; i += 1) {
      blocks.push(
        `-- line comment ${"x".repeat(80)}\n` +
          `/* nested /* inner ${"y".repeat(60)} */ outer */\n` +
          `CREATE FUNCTION public.fn_${i}() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $t${i}$ ${"SELECT 1; ".repeat(12)} $t${i}$;\n`,
      );
    }
    const adversarial = `${blocks.join("")}\n/* unclosed adversarial tail ${"$a$".repeat(200)}`;
    assert.ok(adversarial.length >= 120_000, `Expected >=120k chars, got ${adversarial.length}`);

    // Warm up JIT and take best of 3 runs to filter OS scheduler preemption during parallel test spawn
    parseSql(blocks.slice(0, 10).join(""), "warm.sql");

    let bestParseMs = Infinity;
    let parsed = parseSql("", "empty.sql");
    for (let r = 0; r < 3; r += 1) {
      const t0 = performance.now();
      parsed = parseSql(adversarial, "adversarial-120k.sql");
      bestParseMs = Math.min(bestParseMs, performance.now() - t0);
    }

    assert.ok(parsed.tokenCount > 2000);
    assert.equal(parsed.functions.length, 300);
    assert.ok(bestParseMs < 50, `Expected <50ms linear O(n) parse on 120k SQL, got ${bestParseMs.toFixed(2)}ms`);

    let bestAuditMs = Infinity;
    let report = auditSql("", "empty.sql", "regulated-soc2");
    for (let r = 0; r < 3; r += 1) {
      const t1 = performance.now();
      report = auditSql(adversarial, "adversarial-120k.sql", "regulated-soc2");
      bestAuditMs = Math.min(bestAuditMs, performance.now() - t1);
    }
    assert.equal(report.verdict, "PASS");
    assert.ok(
      bestAuditMs < 50,
      `Expected <50ms full linear O(n) audit on 120k SQL, got ${bestAuditMs.toFixed(2)}ms`,
    );
  });
});

describe("RowFence 12 Security & Zero-Downtime Rules + 4 Profiles", () => {
  it("triggers all 12 rules (RF-RLS-001..008, RF-MIG-001..004) on vulnerable-vibe-saas.sql", () => {
    const sql = readFileSync(join(FIXTURES_DIR, "vulnerable-vibe-saas.sql"), "utf8");
    const report = auditSql(sql, "vulnerable-vibe-saas.sql", "regulated-soc2");

    assert.equal(report.verdict, "BLOCK");
    assert.equal(report.exitCode, 2);

    const seen = new Set(report.findings.map((f) => f.ruleId));
    const expectedRules = [
      "RF-RLS-001",
      "RF-RLS-002",
      "RF-RLS-003",
      "RF-RLS-004",
      "RF-RLS-005",
      "RF-RLS-006",
      "RF-RLS-007",
      "RF-RLS-008",
      "RF-MIG-001",
      "RF-MIG-002",
      "RF-MIG-003",
      "RF-MIG-004",
    ];
    for (const ruleId of expectedRules) {
      assert.ok(seen.has(ruleId), `Expected rule ${ruleId} to fire on vulnerable fixture`);
    }
  });

  it("passes hardened-multitenant-saas.sql with 0 findings across all 4 policy profiles", () => {
    const sql = readFileSync(join(FIXTURES_DIR, "hardened-multitenant-saas.sql"), "utf8");
    for (const profile of ["solo-indie", "agency-client", "regulated-soc2", "ci-strict-gate"]) {
      const report = auditSql(sql, "hardened-multitenant-saas.sql", profile);
      assert.equal(report.verdict, "PASS", `Profile ${profile} should PASS hardened fixture`);
      assert.equal(report.exitCode, 0);
      assert.equal(report.summary.total, 0);
    }
  });

  it("enforces distinct gating thresholds across solo-indie vs agency-client vs regulated-soc2", () => {
    // Only MEDIUM finding (missing FORCE RLS)
    const mediumOnlySql = `
      CREATE TABLE public.notes (id uuid PRIMARY KEY, user_id uuid NOT NULL);
      ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "notes_self" ON public.notes FOR SELECT TO authenticated USING ((SELECT auth.uid()) = user_id);
      CREATE INDEX CONCURRENTLY idx_notes_user_id ON public.notes (user_id);
    `;
    assert.equal(auditSql(mediumOnlySql, "med.sql", "solo-indie").exitCode, 0);
    assert.equal(auditSql(mediumOnlySql, "med.sql", "agency-client").exitCode, 0);
    assert.equal(auditSql(mediumOnlySql, "med.sql", "regulated-soc2").exitCode, 2);
    assert.equal(auditSql(mediumOnlySql, "med.sql", "ci-strict-gate").exitCode, 2);

    // HIGH finding (non-concurrent index) blocks agency-client but not solo-indie
    const highOnlySql = `CREATE INDEX idx_plain ON public.notes (created_at);`;
    assert.equal(auditSql(highOnlySql, "hi.sql", "solo-indie").exitCode, 0);
    assert.equal(auditSql(highOnlySql, "hi.sql", "agency-client").exitCode, 2);
  });

  it("detects explicit anon writes, TRUNCATE, DROP COLUMN, and raw_user_meta_data individually", () => {
    const edgeSql = `
      CREATE TABLE public.leads (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);
      ALTER TABLE public.leads ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.leads FORCE ROW LEVEL SECURITY;
      CREATE POLICY "anon_insert" ON public.leads FOR INSERT TO anon WITH CHECK (raw_user_meta_data ->> 'ok' = 'yes');
      ALTER TABLE public.leads DROP COLUMN tenant_id;
      TRUNCATE TABLE public.leads;
    `;
    const report = auditSql(edgeSql, "edge.sql", "regulated-soc2");
    const rules = new Set(report.findings.map((f) => f.ruleId));
    assert.ok(rules.has("RF-RLS-003"), "raw_user_meta_data must trigger RF-RLS-003");
    assert.ok(rules.has("RF-RLS-005"), "INSERT TO anon must trigger RF-RLS-005");
    assert.equal(
      report.findings.filter((f) => f.ruleId === "RF-MIG-003").length,
      2,
      "Both DROP COLUMN and TRUNCATE without guard must trigger RF-MIG-003",
    );

    const guardedSql = `
      -- rowfence-allow-destructive
      TRUNCATE TABLE public.leads;
    `;
    assert.equal(auditSql(guardedSql, "guarded.sql", "ci-strict-gate").summary.total, 0);
  });
});

describe("RowFence Exporters (SARIF 2.1.0, CWE-1236 CSV, Markdown, JSON)", () => {
  it("produces valid SARIF 2.1.0, CWE-1236 formula-safe CSV, Markdown, and JSON", () => {
    const sql = readFileSync(join(FIXTURES_DIR, "vulnerable-vibe-saas.sql"), "utf8");
    const report = auditSql(sql, "vulnerable-vibe-saas.sql", "regulated-soc2");

    const sarif = JSON.parse(exportReportToSarif(report));
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].tool.driver.name, "RowFence");
    assert.equal(sarif.runs[0].tool.driver.rules.length, 12);
    assert.equal(sarif.runs[0].results.length, report.findings.length);

    // CWE-1236 formula neutralization test
    assert.equal(escapeCsvCell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
    assert.equal(escapeCsvCell("+1+1"), "'+1+1");
    assert.equal(escapeCsvCell("-2+3"), "'-2+3");
    assert.equal(escapeCsvCell("@SUM(A1:A2)"), "'@SUM(A1:A2)");

    const csv = exportReportToCsv(report);
    assert.ok(csv.startsWith("rule_id,severity,cwe,category,table,file,line,column"));
    assert.ok(csv.includes("RF-RLS-001"));

    const md = exportReportToMarkdown(report);
    assert.ok(md.includes("# RowFence PostgreSQL & Supabase RLS Audit Report"));
    assert.ok(md.includes("| `RF-RLS-001` |"));

    const json = JSON.parse(exportReportToJson(report));
    assert.equal(json.verdict, "BLOCK");
  });
});
