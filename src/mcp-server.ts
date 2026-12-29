#!/usr/bin/env node
/**
 * RowFence Native stdio JSON-RPC 2.0 MCP Server (Protocol 2025-03-26).
 * Zero external dependencies, 100% read-only local PostgreSQL/Supabase RLS auditing,
 * multi-tenant access matrix simulation, and hardened SQL + pgTAP generation.
 */
import { createInterface } from "node:readline";
import { auditSql, ROWFENCE_VERSION } from "./auditor.ts";
import { exportReportToSarif } from "./exporters.ts";
import { generateRemediationBundle } from "./generator.ts";
import { simulateAccessMatrix } from "./matrix.ts";
import { PROFILE_NAMES } from "./profiles.ts";

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

const TOOLS = [
  {
    name: "rowfence_audit_sql",
    description:
      "Run linear-time O(n) PostgreSQL & Supabase Row-Level Security (RLS) and zero-downtime migration audit (12 rules: RF-RLS-001..008, RF-MIG-001..004) returning deterministic PASS/BLOCK verdict, findings, and optional SARIF 2.1.0.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["sql"],
      properties: {
        sql: {
          type: "string",
          description: "PostgreSQL or Supabase SQL schema / migration source to audit.",
        },
        filename: {
          type: "string",
          default: "migration.sql",
          description: "Logical filename for report and SARIF locations.",
        },
        profile: {
          type: "string",
          enum: [...PROFILE_NAMES],
          default: "agency-client",
          description: "Policy profile controlling blocking severity thresholds.",
        },
        includeSarif: {
          type: "boolean",
          default: false,
          description: "Include SARIF 2.1.0 JSON payload in the response.",
        },
      },
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "rowfence_simulate_matrix",
    description:
      "Deterministically simulate a Multi-Tenant Access Matrix across 4 personas (anon, authenticated Tenant A, authenticated Tenant B / Cross-Tenant, service_role) x 4 operations (SELECT, INSERT, UPDATE, DELETE) and compute Tenant Isolation Score (0-100).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["sql"],
      properties: {
        sql: {
          type: "string",
          description: "PostgreSQL or Supabase SQL schema / migration source to simulate.",
        },
        filename: {
          type: "string",
          default: "migration.sql",
          description: "Logical SQL filename.",
        },
      },
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: "rowfence_generate_fixes",
    description:
      "Generate copy-ready hardened PostgreSQL/Supabase RLS remediation SQL (ENABLE/FORCE RLS, scoped TO authenticated USING + WITH CHECK policies, SET search_path = '', CREATE INDEX CONCURRENTLY) and a runnable pgTAP isolation test suite without touching any database.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["sql"],
      properties: {
        sql: {
          type: "string",
          description: "PostgreSQL or Supabase SQL schema / migration source to harden and generate pgTAP tests for.",
        },
        filename: {
          type: "string",
          default: "migration.sql",
          description: "Logical SQL filename.",
        },
      },
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
] as const;

function writeJsonRpc(msg: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function sendResult(id: string | number | null, result: unknown): void {
  writeJsonRpc({ jsonrpc: "2.0", id, result });
}

function sendError(id: string | number | null, code: number, message: string): void {
  writeJsonRpc({ jsonrpc: "2.0", id, error: { code, message } });
}

function handleToolCall(
  name: string,
  args: Record<string, unknown>,
): { text: string; isError?: boolean } {
  try {
    if (name === "rowfence_audit_sql") {
      if (typeof args.sql !== "string" || args.sql.trim().length === 0) {
        return { text: JSON.stringify({ error: "Missing non-empty 'sql' argument" }), isError: true };
      }
      const filename = typeof args.filename === "string" ? args.filename : "migration.sql";
      const profile = typeof args.profile === "string" ? args.profile : "agency-client";
      const report = auditSql(args.sql, filename, profile);
      const payload: Record<string, unknown> = { report };
      if (args.includeSarif === true) {
        payload.sarif = JSON.parse(exportReportToSarif(report));
      }
      return { text: JSON.stringify(payload, null, 2) };
    }

    if (name === "rowfence_simulate_matrix") {
      if (typeof args.sql !== "string" || args.sql.trim().length === 0) {
        return { text: JSON.stringify({ error: "Missing non-empty 'sql' argument" }), isError: true };
      }
      const filename = typeof args.filename === "string" ? args.filename : "migration.sql";
      const matrix = simulateAccessMatrix(args.sql, filename);
      return { text: JSON.stringify(matrix, null, 2) };
    }

    if (name === "rowfence_generate_fixes") {
      if (typeof args.sql !== "string" || args.sql.trim().length === 0) {
        return { text: JSON.stringify({ error: "Missing non-empty 'sql' argument" }), isError: true };
      }
      const filename = typeof args.filename === "string" ? args.filename : "migration.sql";
      const bundle = generateRemediationBundle(args.sql, filename);
      return { text: JSON.stringify(bundle, null, 2) };
    }

    return { text: JSON.stringify({ error: `Unknown tool: ${name}` }), isError: true };
  } catch (err) {
    return {
      text: JSON.stringify({ error: err instanceof Error ? err.message : String(err) }),
      isError: true,
    };
  }
}

function handleMessage(rawLine: string): void {
  const trimmed = rawLine.trim();
  if (!trimmed) return;

  let req: JsonRpcRequest;
  try {
    req = JSON.parse(trimmed) as JsonRpcRequest;
  } catch {
    sendError(null, -32700, "Parse error");
    return;
  }

  const id = req.id !== undefined ? req.id : null;
  const method = req.method;

  if (req.id === undefined && method?.startsWith("notifications/")) {
    return;
  }

  if (method === "initialize") {
    sendResult(id, {
      protocolVersion: "2025-03-26",
      capabilities: {
        tools: { listChanged: false },
      },
      serverInfo: {
        name: "rowfence-mcp",
        version: ROWFENCE_VERSION,
      },
    });
    return;
  }

  if (method === "ping") {
    sendResult(id, {});
    return;
  }

  if (method === "tools/list") {
    sendResult(id, { tools: TOOLS });
    return;
  }

  if (method === "tools/call") {
    const params = req.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolArgs =
      typeof params.arguments === "object" && params.arguments !== null
        ? (params.arguments as Record<string, unknown>)
        : {};
    const outcome = handleToolCall(toolName, toolArgs);
    sendResult(id, {
      content: [{ type: "text", text: outcome.text }],
      ...(outcome.isError ? { isError: true } : {}),
    });
    return;
  }

  sendError(id, -32601, `Method not found: ${String(method)}`);
}

const rl = createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

rl.on("line", handleMessage);
