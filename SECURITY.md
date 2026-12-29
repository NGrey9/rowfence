# Security Policy — RowFence

## Supported Versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Security Design Guarantees

- **Zero Runtime & Dev Dependencies:** `package.json` ships with `"dependencies": {}` and `"devDependencies": {}` to eliminate third-party supply-chain risk.
- **Linear-Time `O(n)` SQL Lexing:** No catastrophic backtracking regular expressions (ReDoS-resistant on 120k+ character SQL inputs).
- **100% Read-Only MCP Tools:** All MCP tools declare `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false` and execute strictly locally without network or database sockets.
- **Strict CSP Offline Browser Workbench:** `docs/` enforces `connect-src 'none'`, zero external CDNs, and zero raw HTML sinks (`innerHTML` / `outerHTML` / `document.write` banned).
- **CWE-1236 Formula-Safe CSV:** Spreadsheet export cells beginning with `=`, `+`, `-`, `@`, tab, or CR are neutralized with a leading apostrophe.

## Reporting a Vulnerability

Please report security issues privately via email to `nguyennhanqng123@gmail.com` with `[RowFence Security]` in the subject line. We acknowledge reports within 48 hours.
