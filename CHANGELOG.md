# Changelog

## [1.0.0] - 2026-12-29

### Added
- Linear-time `O(n)` PostgreSQL / Supabase SQL lexer & schema parser (`src/parser.ts`) safely handling `--` comments, nested `/* ... */` block comments, and `$tag$...$tag$` dollar-quoted function bodies.
- 12 deterministic security & zero-downtime migration rules (`RF-RLS-001` through `RF-RLS-008`, `RF-MIG-001` through `RF-MIG-004`) with 4 customizable policy profiles (`solo-indie`, `agency-client`, `regulated-soc2`, `ci-strict-gate`).
- Deterministic Multi-Tenant Access Matrix Simulator (`src/matrix.ts`) across 4 personas × 4 operations with Tenant Isolation Score (0–100).
- Hardened Fix Migration SQL & runnable pgTAP RLS isolation test suite generator (`src/generator.ts`).
- SARIF 2.1.0, CWE-1236 formula-safe CSV, JSON, and Markdown exporters (`src/exporters.ts`).
- Native `stdio` JSON-RPC 2.0 MCP Server (`src/mcp-server.ts`, Protocol `2025-03-26`, 3 read-only tools) + Official MCP Registry `server.json`, `glama.json`, non-root Alpine Node 24 `Dockerfile`, and 40-hex SHA-pinned CI/GHCR/MCP publish workflows.
- 100% offline Strict-CSP 4-tab browser workbench (`docs/`).
