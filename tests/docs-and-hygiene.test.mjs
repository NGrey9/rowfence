import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

function walkFiles(dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (name === ".git" || name === "node_modules" || name === "__pycache__") continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walkFiles(full, out);
    else out.push(full);
  }
  return out;
}

describe("RowFence Public Core Hygiene, Strict CSP, Secret-Scan Safety, MCP Registry & SHA-Pinned Workflows", () => {
  it("has zero runtime/dev dependencies and zero pro-pack or archive leaks", () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
    assert.deepEqual(pkg.dependencies, {});
    assert.deepEqual(pkg.devDependencies, {});
    assert.equal(existsSync(join(ROOT, "pro-packs")), false);
    assert.equal(existsSync(join(ROOT, "pro-pack")), false);
    for (const f of walkFiles(ROOT)) {
      assert.equal(f.endsWith(".zip"), false, `Unexpected .zip in public-core: ${f}`);
      assert.equal(f.endsWith(".sha256"), false, `Unexpected .sha256 in public-core: ${f}`);
    }
  });

  it("contains zero secret-scanner trigger patterns across public-core/", () => {
    const secretRegexes = [
      /eyJhbGciOi[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
      /\b(sk_live|sk_test|rk_live)_[A-Za-z0-9]{16,}/,
      /\bwhsec_[A-Za-z0-9+/=_-]{32,}/,
      /\b(ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}/,
      /\bgithub_pat_[A-Za-z0-9_]{20,}/,
      /\bAKIA[0-9A-Z]{16}\b/,
    ];
    for (const f of walkFiles(ROOT)) {
      if (f.endsWith("docs-and-hygiene.test.mjs")) continue;
      const content = readFileSync(f, "utf8");
      for (const rx of secretRegexes) {
        assert.equal(rx.test(content), false, `Secret-like pattern ${rx} matched in ${f}`);
      }
    }
  });

  it("enforces strict CSP connect-src 'none', 0 CDNs, 0 raw HTML sinks, and clean checkout links in docs/", () => {
    const docsDir = join(ROOT, "docs");
    for (const htmlFile of ["index.html", "privacy.html", "terms.html", "refund.html"]) {
      const html = readFileSync(join(docsDir, htmlFile), "utf8");
      assert.ok(html.includes("connect-src 'none'"), `${htmlFile} missing connect-src 'none'`);
      assert.equal(
        /https?:\/\/(cdn\.|unpkg\.|jsdelivr|fonts\.googleapis)/.test(html),
        false,
        `${htmlFile} references external CDN`,
      );
    }

    const appJs = readFileSync(join(docsDir, "app.js"), "utf8");
    assert.equal(
      /\b(innerHTML|outerHTML|document\.write|insertAdjacentHTML)\b/.test(appJs),
      false,
      "Raw HTML sink found in docs/app.js",
    );

    const indexHtml = readFileSync(join(docsDir, "index.html"), "utf8");
    assert.equal(indexHtml.includes("pending-mint"), false, "pending-mint placeholder still present in docs/index.html");
    for (const url of [
      "https://buy.polar.sh/polar_cl_OVNEGzC96d6FzcPV8SMUrbC2HaRVMhDSrXB7L2Rpz8g",
      "https://buy.polar.sh/polar_cl_X941p5Y3WvmzkG0mow3hwUTpqdRVya0BnrQSc0FRfWF",
      "https://buy.polar.sh/polar_cl_RpetNsleWCiEJzyfABqnu1jQrxXwTN5oM3pLE2R9dO5",
      "https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC",
    ]) {
      assert.ok(indexHtml.includes(url), `Missing live Polar checkout URL in docs/index.html: ${url}`);
    }
    assert.ok(
      indexHtml.includes("https://polar.sh/ngrey9-studio/portal"),
      "Missing Polar Customer Portal link",
    );
  });

  it("validates server.json, glama.json, and non-root Dockerfile OCI label", () => {
    const server = JSON.parse(readFileSync(join(ROOT, "server.json"), "utf8"));
    assert.equal(
      server.$schema,
      "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
    );
    assert.equal(server.name, "io.github.NGrey9/rowfence");
    assert.equal(server.version, "1.0.0");
    assert.ok(server.description.length >= 1 && server.description.length <= 100, `server.json description >100 chars (${server.description.length})`);
    assert.equal(server.packages.length, 1);
    const oci = server.packages[0];
    assert.equal(oci.registryType, "oci");
    assert.equal(oci.identifier, "ghcr.io/ngrey9/rowfence:v1.0.0");
    assert.equal(oci.runtimeHint, "docker");
    assert.deepEqual(oci.transport, { type: "stdio" });
    assert.equal("registryBaseUrl" in oci, false);
    assert.equal("version" in oci, false);

    const glama = JSON.parse(readFileSync(join(ROOT, "glama.json"), "utf8"));
    assert.ok(glama.maintainers.includes("NGrey9"));

    const dockerfile = readFileSync(join(ROOT, "Dockerfile"), "utf8");
    assert.ok(dockerfile.includes('io.modelcontextprotocol.server.name="io.github.NGrey9/rowfence"'));
    assert.ok(dockerfile.includes("USER rowfence"));
  });

  it("pins every GitHub Action in .github/workflows/ to a full 40-hex commit SHA and pins mcp-publisher v1.8.53", () => {
    const wfDir = join(ROOT, ".github", "workflows");
    const files = readdirSync(wfDir).filter((f) => f.endsWith(".yml"));
    assert.ok(
      files.includes("ci.yml") &&
        files.includes("ghcr.yml") &&
        files.includes("mcp-registry-publish.yml"),
    );
    for (const f of files) {
      const text = readFileSync(join(wfDir, f), "utf8");
      const usesMatches = [...text.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1]);
      assert.ok(usesMatches.length > 0, `${f} has no uses: steps`);
      for (const ref of usesMatches) {
        assert.match(ref, /@[0-9a-f]{40}$/, `Unpinned GitHub Action in ${f}: ${ref}`);
      }
    }
    const mcpWf = readFileSync(join(wfDir, "mcp-registry-publish.yml"), "utf8");
    assert.ok(mcpWf.includes("v1.8.53"));
    assert.ok(
      mcpWf.includes("b9517fc6841361743e14153002a62c0ffc1ec69e51579427cfcd7715bfa7edfa"),
    );
    assert.ok(mcpWf.includes("cosign verify-blob"));
  });

  it("validates 1200x630 docs/og-card.png, OG/Twitter meta tags, llms.txt, robots.txt, sitemap.xml, and 4-Pillar footer strip", () => {
    const docsDir = join(ROOT, "docs");
    const pngBuf = readFileSync(join(docsDir, "og-card.png"));
    assert.equal(pngBuf.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", "docs/og-card.png missing PNG signature");
    assert.equal(pngBuf.readUInt32BE(16), 1200, "docs/og-card.png width must be 1200");
    assert.equal(pngBuf.readUInt32BE(20), 630, "docs/og-card.png height must be 630");

    const indexHtml = readFileSync(join(docsDir, "index.html"), "utf8");
    for (const meta of [
      '<meta property="og:title"',
      '<meta property="og:description"',
      '<meta property="og:image" content="https://ngrey9.github.io/rowfence/og-card.png">',
      '<meta property="og:url" content="https://ngrey9.github.io/rowfence/">',
      '<meta property="og:type" content="website">',
      '<meta name="twitter:card" content="summary_large_image">',
      '<meta name="twitter:image" content="https://ngrey9.github.io/rowfence/og-card.png">',
      "VeriStack 4-Pillar Local Guardrail Suite",
      "https://ngrey9.github.io/burnclamp/",
      "https://ngrey9.github.io/pinfence/",
      "https://ngrey9.github.io/hookguard/",
      "https://ngrey9.github.io/veristack-studio/",
    ]) {
      assert.ok(indexHtml.includes(meta), `docs/index.html missing ${meta}`);
    }

    const readmeMd = readFileSync(join(ROOT, "README.md"), "utf8");
    for (const tok of [
      "VeriStack 4-Pillar Local Guardrail Suite",
      "https://ngrey9.github.io/burnclamp/",
      "https://ngrey9.github.io/pinfence/",
      "https://ngrey9.github.io/hookguard/",
      "https://ngrey9.github.io/veristack-studio/",
    ]) {
      assert.ok(readmeMd.includes(tok), `README.md missing ${tok}`);
    }

    const robots = readFileSync(join(docsDir, "robots.txt"), "utf8");
    assert.match(robots, /Allow:\s*\//);
    assert.ok(robots.includes("Sitemap: https://ngrey9.github.io/rowfence/sitemap.xml"));

    const sitemap = readFileSync(join(docsDir, "sitemap.xml"), "utf8");
    for (const loc of [
      "https://ngrey9.github.io/rowfence/",
      "https://ngrey9.github.io/rowfence/llms.txt",
      "https://ngrey9.github.io/rowfence/privacy.html",
      "https://ngrey9.github.io/rowfence/terms.html",
      "https://ngrey9.github.io/rowfence/refund.html",
    ]) {
      assert.ok(sitemap.includes(`<loc>${loc}</loc>`), `sitemap.xml missing ${loc}`);
    }

    const llms = readFileSync(join(docsDir, "llms.txt"), "utf8");
    for (const tok of [
      "io.github.NGrey9/rowfence",
      "ghcr.io/ngrey9/rowfence:v1.0.0",
      "https://github.com/NGrey9/rowfence",
      "https://ngrey9.github.io/rowfence/",
      "https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC",
    ]) {
      assert.ok(llms.includes(tok), `llms.txt missing ${tok}`);
    }
  });
});
