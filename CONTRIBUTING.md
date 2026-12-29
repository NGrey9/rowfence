# Contributing to RowFence

Thank you for contributing to RowFence!

## Engineering Standards

1. **Zero Dependencies:** Never add runtime or dev npm dependencies (`dependencies: {}`, `devDependencies: {}`).
2. **Node.js 24 TypeScript Strip-Types:** Keep all `src/*.ts` code compatible with `erasableSyntaxOnly: true` and `verbatimModuleSyntax: true` (`import type` for types, no `enum` or parameter properties).
3. **Linear-Time Parsing:** Keep `src/parser.ts` strictly `O(n)` — verify the 120,000-char adversarial ReDoS test passes well under 50ms.
4. **Offline Strict-CSP Docs:** Any change to `docs/` must keep `connect-src 'none'`, zero CDNs, and zero `innerHTML`/`outerHTML`/`document.write` sinks.
5. **SHA-Pinned CI:** Pin every GitHub Action in `.github/workflows/` to a full 40-hex commit SHA.

## Running Tests

```bash
npm test
python tests/playwright-subpath-audit.py
```
