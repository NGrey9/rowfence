#!/usr/bin/env node
/**
 * RowFence CLI — Local-first PostgreSQL & Supabase RLS Auditor, Access Matrix Simulator,
 * Zero-Downtime Migration Gate & pgTAP Generator (Zero Dependencies, Node 24+).
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";
import { auditSqlSources, ROWFENCE_VERSION } from "./auditor.ts";
import {
  exportReportToCsv,
  exportReportToJson,
  exportReportToMarkdown,
  exportReportToSarif,
} from "./exporters.ts";
import { generateRemediationBundleSources } from "./generator.ts";
import { simulateAccessMatrixSources } from "./matrix.ts";
import { BUILTIN_PROFILES, PROFILE_NAMES } from "./profiles.ts";
import type { SqlSourceInput } from "./types.ts";

function printHelp(): void {
  process.stdout.write(
    [
      `RowFence v${ROWFENCE_VERSION} — PostgreSQL & Supabase RLS Auditor, Access Matrix & pgTAP Generator`,
      "",
      "Usage:",
      "  rowfence audit <path...> [--profile <name>] [--format json|sarif|csv|md] [--out <file>]",
      "  rowfence matrix <path...> [--out <file>]",
      "  rowfence fix <path...> [--out <file>]",
      "  rowfence pgtap <path...> [--out <file>]",
      "  rowfence profiles",
      "  rowfence version",
      "",
      `Profiles: ${PROFILE_NAMES.join(", ")}`,
      "Exit Codes: 0 = PASS, 2 = BLOCK (policy violation), 1 = CLI usage/runtime error",
      "",
    ].join("\n"),
  );
}

function collectSqlSources(paths: string[]): SqlSourceInput[] {
  const sources: SqlSourceInput[] = [];
  const cwd = process.cwd();

  const walk = (target: string): void => {
    const abs = resolve(target);
    const st = statSync(abs);
    if (st.isDirectory()) {
      const items = readdirSync(abs).sort();
      for (const item of items) {
        if (item === "node_modules" || item === ".git") continue;
        walk(join(abs, item));
      }
      return;
    }
    if (extname(abs).toLowerCase() === ".sql" || paths.includes(target)) {
      const rel = relative(cwd, abs).replace(/\\/g, "/") || abs;
      sources.push({ file: rel, content: readFileSync(abs, "utf8") });
    }
  };

  for (const p of paths) {
    walk(p);
  }
  return sources;
}

function parseFlags(argv: string[]): { positional: string[]; flags: Map<string, string> } {
  const positional: string[] = [];
  const flags = new Map<string, string>();
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq !== -1) {
        flags.set(a.slice(2, eq), a.slice(eq + 1));
      } else {
        const next = argv[i + 1];
        if (next && !next.startsWith("--")) {
          flags.set(a.slice(2), next);
          i += 1;
        } else {
          flags.set(a.slice(2), "true");
        }
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function emitOutput(content: string, outPath?: string): void {
  if (outPath) {
    writeFileSync(resolve(outPath), content, "utf8");
    process.stderr.write(`Wrote output to ${outPath}\n`);
  } else {
    process.stdout.write(content);
  }
}

export function runCli(argv: string[]): number {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === "-h" || cmd === "--help" || cmd === "help") {
    printHelp();
    return 0;
  }

  if (cmd === "version" || cmd === "-v" || cmd === "--version") {
    process.stdout.write(`${ROWFENCE_VERSION}\n`);
    return 0;
  }

  if (cmd === "profiles") {
    process.stdout.write(`${JSON.stringify(BUILTIN_PROFILES, null, 2)}\n`);
    return 0;
  }

  const { positional, flags } = parseFlags(rest);
  if (positional.length === 0) {
    process.stderr.write(`Error: "${cmd}" requires at least one SQL file or directory path.\n`);
    return 1;
  }

  const sources = collectSqlSources(positional);
  if (sources.length === 0) {
    process.stderr.write("Error: No .sql files found in specified path(s).\n");
    return 1;
  }

  const outPath = flags.get("out");

  if (cmd === "audit") {
    const profile = flags.get("profile") ?? "agency-client";
    const format = (flags.get("format") ?? "json").toLowerCase();
    const report = auditSqlSources(sources, profile);
    let output: string;
    if (format === "sarif") output = exportReportToSarif(report);
    else if (format === "csv") output = exportReportToCsv(report);
    else if (format === "md" || format === "markdown") output = exportReportToMarkdown(report);
    else if (format === "json") output = exportReportToJson(report);
    else {
      process.stderr.write(`Error: Unsupported format "${format}". Use json, sarif, csv, or md.\n`);
      return 1;
    }
    emitOutput(output, outPath);
    return report.exitCode;
  }

  if (cmd === "matrix") {
    const report = simulateAccessMatrixSources(sources);
    emitOutput(`${JSON.stringify(report, null, 2)}\n`, outPath);
    return report.verdict === "PASS" ? 0 : 2;
  }

  if (cmd === "fix") {
    const bundle = generateRemediationBundleSources(sources);
    emitOutput(bundle.fixSql, outPath);
    return 0;
  }

  if (cmd === "pgtap") {
    const bundle = generateRemediationBundleSources(sources);
    emitOutput(bundle.pgtapSql, outPath);
    return 0;
  }

  process.stderr.write(`Error: Unknown command "${cmd}". Run "rowfence --help".\n`);
  return 1;
}

if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, "/")}` || process.argv[1]?.endsWith("cli.ts")) {
  try {
    process.exitCode = runCli(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`RowFence error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
  }
}
