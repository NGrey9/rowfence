import { ROWFENCE_VERSION, RULE_CATALOG } from "./auditor.ts";
import type { AuditReport, Severity } from "./types.ts";

function severityToSarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "CRITICAL" || sev === "HIGH") return "error";
  if (sev === "MEDIUM") return "warning";
  return "note";
}

export function exportReportToSarif(report: AuditReport): string {
  const rules = Object.values(RULE_CATALOG).map((rule) => ({
    id: rule.id,
    name: rule.id,
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.remediation },
    defaultConfiguration: { level: severityToSarifLevel(rule.severity) },
    properties: {
      tags: ["security", "postgresql", "supabase", "rls", rule.cwe],
      severity: rule.severity,
      cwe: rule.cwe,
      category: rule.category,
    },
  }));

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: severityToSarifLevel(f.severity),
    message: { text: `${f.message} Remediation: ${f.remediation}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.file.replace(/\\/g, "/") },
          region: {
            startLine: Math.max(1, f.line),
            startColumn: Math.max(1, f.column),
            snippet: { text: f.snippet },
          },
        },
      },
    ],
    properties: {
      severity: f.severity,
      cwe: f.cwe,
      category: f.category,
      ...(f.table ? { table: f.table } : {}),
    },
  }));

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "RowFence",
            version: ROWFENCE_VERSION,
            informationUri: "https://ngrey9.github.io/rowfence/",
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            exitCode: report.exitCode,
          },
        ],
        results,
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}

/**
 * CWE-1236 formula-injection safe CSV cell encoder.
 * Prefixes cells starting with =, +, -, @, tab, or CR with a single quote.
 */
export function escapeCsvCell(value: string | number): string {
  let str = String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (str.includes('"') || str.includes(",") || str.includes("\n") || str.includes("\r")) {
    return `"${str.replaceAll('"', '""')}"`;
  }
  return str;
}

export function exportReportToCsv(report: AuditReport): string {
  const header = [
    "rule_id",
    "severity",
    "cwe",
    "category",
    "table",
    "file",
    "line",
    "column",
    "title",
    "message",
    "remediation",
    "snippet",
  ].join(",");

  const rows = report.findings.map((f) =>
    [
      f.ruleId,
      f.severity,
      f.cwe,
      f.category,
      f.table ?? "",
      f.file,
      f.line,
      f.column,
      f.title,
      f.message,
      f.remediation,
      f.snippet,
    ]
      .map(escapeCsvCell)
      .join(","),
  );

  return `${[header, ...rows].join("\n")}\n`;
}

export function exportReportToMarkdown(report: AuditReport): string {
  const lines: string[] = [
    `# RowFence PostgreSQL & Supabase RLS Audit Report`,
    "",
    `- **Verdict:** \`${report.verdict}\` (exit code \`${report.exitCode}\`)`,
    `- **Profile:** \`${report.profile}\``,
    `- **Files Scanned:** ${report.filesScanned}`,
    `- **Tables / Policies / Functions:** ${report.tablesAnalyzed} / ${report.policiesAnalyzed} / ${report.functionsAnalyzed}`,
    `- **Duration:** ${report.durationMs} ms`,
    `- **Findings:** ${report.summary.total} (Critical: ${report.summary.critical}, High: ${report.summary.high}, Medium: ${report.summary.medium}, Low: ${report.summary.low})`,
    "",
  ];

  if (report.findings.length === 0) {
    lines.push("No RLS security or zero-downtime migration findings detected.");
    return `${lines.join("\n")}\n`;
  }

  lines.push("| Rule | Severity | CWE | Location | Message |");
  lines.push("| --- | --- | --- | --- | --- |");
  for (const f of report.findings) {
    const loc = `${f.file}:${f.line}:${f.column}`;
    lines.push(
      `| \`${f.ruleId}\` | **${f.severity}** | ${f.cwe} | \`${loc}\` | ${f.message.replaceAll("|", "\\|")} |`,
    );
  }
  lines.push("");
  return `${lines.join("\n")}\n`;
}

export function exportReportToJson(report: AuditReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
