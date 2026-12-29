import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  auditSql,
  generateRemediationBundle,
  simulateAccessMatrix,
} from "../src/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const FIXTURES_DIR = join(ROOT, "fixtures");

describe("RowFence Multi-Tenant Access Matrix Simulator", () => {
  it("scores vulnerable-vibe-saas.sql <30 (BLOCK) and detects all leak statuses", () => {
    const sql = readFileSync(join(FIXTURES_DIR, "vulnerable-vibe-saas.sql"), "utf8");
    const matrix = simulateAccessMatrix(sql, "vulnerable-vibe-saas.sql");

    assert.equal(matrix.verdict, "BLOCK");
    assert.ok(
      matrix.isolationScore < 30,
      `Expected vulnerable isolationScore <30, got ${matrix.isolationScore}`,
    );
    assert.equal(matrix.grade, "F");
    assert.ok(matrix.bypassCells > 0, "Expected BYPASS_RLS_DISABLED cells");
    assert.ok(matrix.anonExposedCells > 0, "Expected LEAK_ANON_EXPOSED cells");
    assert.ok(matrix.crossTenantCells > 0, "Expected LEAK_CROSS_TENANT cells");
  });

  it("scores hardened-multitenant-saas.sql 100/100 (Grade A, PASS, 0 leaks)", () => {
    const sql = readFileSync(join(FIXTURES_DIR, "hardened-multitenant-saas.sql"), "utf8");
    const matrix = simulateAccessMatrix(sql, "hardened-multitenant-saas.sql");

    assert.equal(matrix.isolationScore, 100);
    assert.equal(matrix.grade, "A");
    assert.equal(matrix.verdict, "PASS");
    assert.equal(matrix.leakCells, 0);
    assert.equal(matrix.totalTables, 5);
    for (const tbl of matrix.tables) {
      assert.equal(tbl.cells.length, 16);
      assert.equal(tbl.tableScore, 100);
    }
  });
});

describe("RowFence Auto-Fix SQL & Runnable pgTAP Generator", () => {
  it("generates hardened fix SQL that passes re-audit with 0 criticals and recovers 100/100 matrix isolation", () => {
    const vulnSql = readFileSync(join(FIXTURES_DIR, "vulnerable-vibe-saas.sql"), "utf8");
    const bundle = generateRemediationBundle(vulnSql, "vulnerable-vibe-saas.sql");

    assert.ok(bundle.tablesHardened >= 6);
    assert.ok(bundle.policiesGenerated >= 24);
    assert.ok(bundle.functionsHardened >= 1);
    assert.ok(bundle.indexesGenerated >= 2);
    assert.ok(bundle.fixSql.includes("ENABLE ROW LEVEL SECURITY;"));
    assert.ok(bundle.fixSql.includes("FORCE ROW LEVEL SECURITY;"));
    assert.ok(bundle.fixSql.includes("SET search_path = '';"));
    assert.ok(bundle.fixSql.includes("CREATE INDEX CONCURRENTLY"));

    // Re-audit generated fix SQL standalone under strictest profile
    const fixAudit = auditSql(bundle.fixSql, "rowfence-fix.sql", "ci-strict-gate");
    assert.equal(fixAudit.summary.critical, 0);
    assert.equal(fixAudit.summary.total, 0);
    assert.equal(fixAudit.verdict, "PASS");

    // Re-audit combined migration (vulnerable + remediation migration)
    const combinedSql = `${vulnSql}\n\n${bundle.fixSql}`;
    const mergedAudit = auditSql(combinedSql, "merged.sql", "solo-indie");
    assert.equal(mergedAudit.summary.critical, 0);
    assert.equal(mergedAudit.summary.rlsFindings, 0);
    assert.equal(mergedAudit.verdict, "PASS");

    const mergedMatrix = simulateAccessMatrix(combinedSql, "merged.sql");
    assert.equal(mergedMatrix.isolationScore, 100);
    assert.equal(mergedMatrix.verdict, "PASS");
    assert.equal(mergedMatrix.leakCells, 0);
  });

  it("generates valid runnable pgTAP SQL with exact plan count and cross-tenant assertions", () => {
    const sql = readFileSync(join(FIXTURES_DIR, "hardened-multitenant-saas.sql"), "utf8");
    const bundle = generateRemediationBundle(sql, "hardened-multitenant-saas.sql");

    assert.ok(bundle.pgtapSql.includes("BEGIN;"));
    assert.ok(bundle.pgtapSql.includes(`SELECT plan(${bundle.pgtapPlanCount});`));
    assert.ok(bundle.pgtapSql.includes("SET LOCAL ROLE anon;"));
    assert.ok(bundle.pgtapSql.includes("SET LOCAL ROLE authenticated;"));
    assert.ok(bundle.pgtapSql.includes("SELECT is_empty("));
    assert.ok(bundle.pgtapSql.includes("SELECT * FROM finish();"));
    assert.ok(bundle.pgtapSql.includes("ROLLBACK;"));

    const okCount = (bundle.pgtapSql.match(/SELECT ok\(/g) ?? []).length;
    const emptyCount = (bundle.pgtapSql.match(/SELECT is_empty\(/g) ?? []).length;
    assert.equal(okCount + emptyCount, bundle.pgtapPlanCount);
  });
});

describe("RowFence CLI & Native stdio MCP Server E2E", () => {
  it("runs CLI commands with deterministic exit codes (2 on BLOCK, 0 on PASS)", () => {
    const cliPath = join(ROOT, "src", "cli.ts");
    const vulnPath = join(FIXTURES_DIR, "vulnerable-vibe-saas.sql");
    const hardPath = join(FIXTURES_DIR, "hardened-multitenant-saas.sql");

    const resVuln = spawnSync(process.execPath, [cliPath, "audit", vulnPath, "--profile", "agency-client"], {
      encoding: "utf8",
    });
    assert.equal(resVuln.status, 2);
    const vulnJson = JSON.parse(resVuln.stdout);
    assert.equal(vulnJson.verdict, "BLOCK");

    const resHard = spawnSync(process.execPath, [cliPath, "audit", hardPath, "--profile", "ci-strict-gate"], {
      encoding: "utf8",
    });
    assert.equal(resHard.status, 0);
    const hardJson = JSON.parse(resHard.stdout);
    assert.equal(hardJson.verdict, "PASS");

    const resFix = spawnSync(process.execPath, [cliPath, "fix", vulnPath], { encoding: "utf8" });
    assert.equal(resFix.status, 0);
    assert.ok(resFix.stdout.includes("ENABLE ROW LEVEL SECURITY;"));
  });

  it("serves JSON-RPC 2.0 MCP protocol 2025-03-26 over stdio across all 3 read-only tools", async () => {
    const mcpPath = join(ROOT, "src", "mcp-server.ts");
    const vulnSql = readFileSync(join(FIXTURES_DIR, "vulnerable-vibe-saas.sql"), "utf8");
    const hardSql = readFileSync(join(FIXTURES_DIR, "hardened-multitenant-saas.sql"), "utf8");

    const requests = [
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "rowfence-test", version: "1.0.0" },
        },
      },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 2, method: "ping" },
      { jsonrpc: "2.0", id: 3, method: "tools/list", params: {} },
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "rowfence_audit_sql",
          arguments: { sql: vulnSql, profile: "regulated-soc2", includeSarif: true },
        },
      },
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "rowfence_simulate_matrix",
          arguments: { sql: hardSql },
        },
      },
      {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: {
          name: "rowfence_generate_fixes",
          arguments: { sql: vulnSql },
        },
      },
      { jsonrpc: "2.0", id: 7, method: "unknown/method" },
    ];

    const out = await new Promise<string>((resolvePromise, rejectPromise) => {
      const child = spawn(process.execPath, [mcpPath], { stdio: ["pipe", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => {
        stdout += String(d);
      });
      child.stderr.on("data", (d) => {
        stderr += String(d);
      });
      child.on("error", rejectPromise);
      child.on("close", (code) => {
        if (code !== 0) rejectPromise(new Error(`MCP exited ${code}: ${stderr}`));
        else resolvePromise(stdout);
      });
      for (const req of requests) {
        child.stdin.write(`${JSON.stringify(req)}\n`);
      }
      child.stdin.end();
    });

    const responses = out
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));

    const init = responses.find((r) => r.id === 1);
    assert.equal(init.result.protocolVersion, "2025-03-26");
    assert.equal(init.result.serverInfo.name, "rowfence-mcp");

    const ping = responses.find((r) => r.id === 2);
    assert.deepEqual(ping.result, {});

    const list = responses.find((r) => r.id === 3);
    const tools = list.result.tools;
    assert.deepEqual(
      tools.map((t: { name: string }) => t.name),
      ["rowfence_audit_sql", "rowfence_simulate_matrix", "rowfence_generate_fixes"],
    );
    for (const tool of tools) {
      assert.deepEqual(tool.annotations, {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      });
    }

    const auditCall = JSON.parse(responses.find((r) => r.id === 4).result.content[0].text);
    assert.equal(auditCall.report.verdict, "BLOCK");
    assert.equal(auditCall.sarif.version, "2.1.0");

    const matrixCall = JSON.parse(responses.find((r) => r.id === 5).result.content[0].text);
    assert.equal(matrixCall.isolationScore, 100);
    assert.equal(matrixCall.verdict, "PASS");

    const fixCall = JSON.parse(responses.find((r) => r.id === 6).result.content[0].text);
    assert.ok(fixCall.fixSql.includes("ENABLE ROW LEVEL SECURITY;"));
    assert.ok(fixCall.pgtapSql.includes("SELECT plan("));

    const unknownMethod = responses.find((r) => r.id === 7);
    assert.equal(unknownMethod.error.code, -32601);
  });
});
