# RowFence v1.0.0

**Local-First, Zero-Dependency PostgreSQL & Supabase Row-Level Security (RLS) Policy Auditor, Multi-Tenant Access Matrix Simulator, Zero-Downtime Migration Gate, pgTAP Test Generator & Official MCP Registry `stdio` Server (`io.github.NGrey9/rowfence`).**

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](./LICENSE)
[![Node.js >=24](https://img.shields.io/badge/Node.js-%3E%3D24.0.0-38bdf8.svg)](https://nodejs.org/)
[![Dependencies: 0](https://img.shields.io/badge/Dependencies-0-10b981.svg)](./package.json)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ngrey9-rowfence-5d58bba0/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ngrey9-rowfence-5d58bba0)


**Live 100% Offline Workbench (Strict CSP `connect-src 'none'`):** https://ngrey9.github.io/rowfence/

---

## Why RowFence?

One missing `ENABLE ROW LEVEL SECURITY`, one `USING (true)` debug policy, or one `auth.jwt() -> 'user_metadata'` check exposes **every customer row in your Supabase or PostgreSQL database** over PostgREST. Meanwhile, a single non-concurrent `CREATE INDEX` or `ADD COLUMN ... NOT NULL` without `DEFAULT` locks production writes mid-deploy.

RowFence catches all 12 critical RLS and zero-downtime migration defects **deterministically, locally, in `<10 ms`** — with **zero runtime dependencies**, **zero database credentials required**, and **zero telemetry**.

## Core Capabilities (MIT Open Core)

1. **Linear-Time `O(n)` PostgreSQL / Supabase SQL Lexer & Schema Parser (`src/parser.ts`)**
   - Safely strips `--` line comments, nested `/* ... */` block comments, and `$tag$...$tag$` dollar-quoted function bodies in strictly linear `O(n)` time (verified `<20 ms` on 120,000-char adversarial SQL).
2. **12 High-Signal Security & Zero-Downtime Rules (`src/auditor.ts`)**
   | Rule | Severity | CWE | Description |
   | --- | --- | --- | --- |
   | `RF-RLS-001` | CRITICAL | CWE-862 | Public-schema table missing `ENABLE ROW LEVEL SECURITY` |
   | `RF-RLS-002` | CRITICAL | CWE-284 | Blanket `USING (true)` or `WITH CHECK (true)` on permissive policy |
   | `RF-RLS-003` | CRITICAL | CWE-639 | Policy trusting user-modifiable `user_metadata` / `raw_user_meta_data` |
   | `RF-RLS-004` | CRITICAL | CWE-426 | `SECURITY DEFINER` function missing explicit `SET search_path = ''` |
   | `RF-RLS-005` | HIGH | CWE-285 | `CREATE POLICY` omitting `TO <role>` (defaults to `PUBLIC`/`anon`) or granting `anon` writes |
   | `RF-RLS-006` | HIGH | CWE-639 | `UPDATE` or `ALL` policy defining `USING (...)` without `WITH CHECK (...)` |
   | `RF-RLS-007` | HIGH | CWE-276 | Excessive `GRANT` to `anon` or `PUBLIC` on sensitive tables |
   | `RF-RLS-008` | MEDIUM | CWE-863 | Missing `FORCE ROW LEVEL SECURITY` or unscoped `storage.objects` policy |
   | `RF-MIG-001` | HIGH | CWE-662 | `CREATE INDEX` without `CONCURRENTLY` (production write lock) |
   | `RF-MIG-002` | HIGH | CWE-662 | `ALTER TABLE ADD COLUMN ... NOT NULL` without `DEFAULT` |
   | `RF-MIG-003` | HIGH | CWE-404 | Destructive `DROP TABLE`, `DROP COLUMN`, or `TRUNCATE` without `-- rowfence-allow-destructive` |
   | `RF-MIG-004` | MEDIUM | CWE-400 | Column referenced in RLS `USING (...)` lacks a matching index |
3. **Deterministic Multi-Tenant Access Matrix Simulator (`src/matrix.ts`)**
   - Evaluates every table across 4 personas (`anon`, `authenticated (Tenant A)`, `authenticated (Tenant B / Cross-Tenant)`, `service_role`) × 4 operations (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) and outputs a deterministic **Tenant Isolation Score (0–100)**.
4. **Hardened Fix SQL & Runnable pgTAP Test Generator (`src/generator.ts`)**
   - Synthesizes copy-ready `ENABLE/FORCE ROW LEVEL SECURITY`, `REVOKE`, scoped `TO authenticated USING + WITH CHECK` policies, `ALTER FUNCTION ... SET search_path = ''`, `CREATE INDEX CONCURRENTLY`, plus a runnable `BEGIN; SELECT plan(...); ... ROLLBACK;` pgTAP test file.
5. **SARIF 2.1.0, CWE-1236 Formula-Safe CSV, JSON & Markdown Exporters (`src/exporters.ts`)**
6. **Native `stdio` JSON-RPC 2.0 MCP Server (`src/mcp-server.ts`)**
   - Protocol `2025-03-26`, read-only annotations, 3 tools: `rowfence_audit_sql`, `rowfence_simulate_matrix`, `rowfence_generate_fixes`.

---

## Quick Start (Zero Install, Node.js 24+)

```bash
git clone https://github.com/NGrey9/rowfence.git
cd rowfence

# Audit a Supabase migrations directory (exit 0 PASS, exit 2 BLOCK)
node src/cli.ts audit fixtures/vulnerable-vibe-saas.sql --profile agency-client --format md
node src/cli.ts audit fixtures/hardened-multitenant-saas.sql --profile regulated-soc2 --format sarif

# Simulate 4x4 Multi-Tenant Access Matrix
node src/cli.ts matrix fixtures/vulnerable-vibe-saas.sql

# Generate Hardened Fix SQL & Runnable pgTAP Isolation Suite
node src/cli.ts fix fixtures/vulnerable-vibe-saas.sql --out rowfence-fix.sql
node src/cli.ts pgtap fixtures/hardened-multitenant-saas.sql --out rls_isolation.pgtap.sql

# Run full zero-dep test suite
npm test
```

## Official MCP Server (`io.github.NGrey9/rowfence`)

Run directly via Docker (air-gapped `--network none`) or Node.js 24:

```json
{
  "mcpServers": {
    "rowfence": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "--network", "none", "ghcr.io/ngrey9/rowfence:v1.0.0"]
    }
  }
}
```

## Policy Profiles

- `solo-indie` — Fails on `CRITICAL`
- `agency-client` — Fails on `CRITICAL`, `HIGH`
- `regulated-soc2` — Fails on `CRITICAL`, `HIGH`, `MEDIUM` (SOC 2 CC6.1 / ISO 27001 / GDPR Art. 32)
- `ci-strict-gate` — Fails on any finding (`maxFindings: 0`)

## Commercial Pro Packs (Optional · Live on Polar.sh)

RowFence's core engine, CLI, MCP server, and offline workbench are 100% MIT open source. Optional one-time Pro Packs (instant Polar.sh license key + reproducible SHA-256 verified `.zip` archive, 14-day refund guarantee) accelerate teams:
- **[Solo Indie Dev Pack — `$9` One-Time](https://buy.polar.sh/polar_cl_OVNEGzC96d6FzcPV8SMUrbC2HaRVMhDSrXB7L2Rpz8g)** (`RFENCE-SOLO-`, 3 activations) — 12 battle-tested Supabase/PostgreSQL RLS blueprints + local pgTAP harness + Claude Code/Cursor MCP configs.
- **[Agency Multi-Client Pack — `$19` One-Time](https://buy.polar.sh/polar_cl_X941p5Y3WvmzkG0mow3hwUTpqdRVya0BnrQSc0FRfWF)** (`RFENCE-AGENCY-`, 10 activations) — Everything in Solo + multi-repo migration batch auditor (branded printable HTML attestation + CWE-1236 CSV), Supabase/Neon pre-launch checklist, and n8n schema-drift alert workflow.
- **[Startup CI & SOC 2 Pack — `$39` One-Time](https://buy.polar.sh/polar_cl_RpetNsleWCiEJzyfABqnu1jQrxXwTN5oM3pLE2R9dO5)** (`RFENCE-TEAM-`, 50 activations) — Everything in Agency + 40-hex SHA-pinned GitHub Actions SARIF + pgTAP CI gate, zero-downtime expand-and-contract playbook, custom SQL rule compiler, and SOC 2 CC6.1 / ISO 27001 / GDPR Art. 32 evidence pack.
- **[VeriStack Studio All-in-One Bundle — `$49` One-Time](https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC)** — Instant access to VeriStack Studio Pro Packs · Manage orders anytime in the [Polar Customer Portal](https://polar.sh/ngrey9-studio/portal).

---

## VeriStack 4-Pillar Local Guardrail Suite

All 4 local-first guardrails run with **0 runtime dependencies**, **Node.js 24+**, **Strict CSP offline browser workbenches**, **MIT Open Core**, and verified **Official MCP Registry** (`io.github.NGrey9/*`) + **GHCR** OCI images:

| Pillar | Focus | Offline Workbench | GitHub & Official MCP Registry |
| :--- | :--- | :--- | :--- |
| **BurnClamp** | AI Agent & MCP FinOps · `BigInt` Micro-USD · Bloat X-Ray | [ngrey9.github.io/burnclamp/](https://ngrey9.github.io/burnclamp/) | [NGrey9/burnclamp](https://github.com/NGrey9/burnclamp) (`io.github.NGrey9/burnclamp`) |
| **PinFence** | MCP Tool-Poisoning · `O(n)` Tag-Block Decoder · `mcp.lock.json` | [ngrey9.github.io/pinfence/](https://ngrey9.github.io/pinfence/) | [NGrey9/pinfence](https://github.com/NGrey9/pinfence) (`io.github.NGrey9/pinfence`) |
| **HookGuard** | 7-Scheme RFC 4231 HMAC Verifier · `20->100` Loopback Chaos | [ngrey9.github.io/hookguard/](https://ngrey9.github.io/hookguard/) | [NGrey9/hookguard](https://github.com/NGrey9/hookguard) (`io.github.NGrey9/hookguard`) |
| **RowFence** *(this repo)* | 12 Postgres/Supabase RLS Rules · 4×4 Matrix · pgTAP Gen | [ngrey9.github.io/rowfence/](https://ngrey9.github.io/rowfence/) | `io.github.NGrey9/rowfence` |

Explore all 14 local-first kits & 8 Official MCP Registry servers at **[VeriStack Studio](https://ngrey9.github.io/veristack-studio/)** or save `$48` with the **[$49 All-in-One Bundle (Polar.sh)](https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC)**.
