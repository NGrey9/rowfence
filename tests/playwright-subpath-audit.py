"""Playwright Chromium Subpath (/rowfence/) Responsive, Interactive 4-Tab & XSS Audit."""
import http.server
import pathlib
import socketserver
import threading
from playwright.sync_api import sync_playwright

DOCS_DIR = pathlib.Path(__file__).resolve().parent.parent / "docs"
SUBPATH = "/rowfence"


class SubpathHandler(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path):
        clean = path.split("?", 1)[0].split("#", 1)[0]
        if clean == SUBPATH or clean == SUBPATH + "/":
            rel = "index.html"
        elif clean.startswith(SUBPATH + "/"):
            rel = clean[len(SUBPATH) + 1:]
        else:
            return str(DOCS_DIR / "__subpath_violation_404__")
        return str((DOCS_DIR / rel).resolve())

    def log_message(self, format, *args):
        pass


def launch_browser(p):
    last_err = None
    for opts in ({"headless": True}, {"headless": True, "channel": "chrome"}, {"headless": True, "channel": "msedge"}):
        try:
            return p.chromium.launch(**opts)
        except Exception as exc:
            last_err = exc
    raise last_err


def main():
    with socketserver.TCPServer(("127.0.0.1", 0), SubpathHandler) as httpd:
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{port}{SUBPATH}/"

        with sync_playwright() as p:
            browser = launch_browser(p)
            for label, vp in [("desktop-1440", {"width": 1440, "height": 900}), ("mobile-390", {"width": 390, "height": 844})]:
                page = browser.new_page(viewport=vp)
                console_errs = []
                page_errs = []
                failed_reqs = []
                page.on("console", lambda m: console_errs.append(m.text) if m.type == "error" else None)
                page.on("pageerror", lambda e: page_errs.append(str(e)))
                page.on("requestfailed", lambda r: failed_reqs.append(r.url))

                page.goto(base_url, wait_until="networkidle")
                overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
                assert overflow <= 1, f"{label}: initial horizontal overflow {overflow}px"

                # Tab 1: SQL & Migration Auditor
                assert page.locator("#audit-verdict-kpi").inner_text().strip() == "BLOCK"
                assert int(page.locator("#audit-total-kpi").inner_text().strip()) >= 12
                page.locator("#fixture-hardened-saas").click()
                assert page.locator("#audit-verdict-kpi").inner_text().strip() == "PASS"
                assert int(page.locator("#audit-total-kpi").inner_text().strip()) == 0

                # XSS probe in Tab 1 SQL editor (table & policy names containing HTML tags)
                xss_sql = 'CREATE TABLE public."<img src=x onerror=window.__xss=1>" (id uuid PRIMARY KEY); CREATE POLICY "<svg onload=window.__xss=2>" ON public.t USING (true);'
                page.locator("#audit-sql").fill(xss_sql)
                page.locator("#btn-run-audit").click()
                assert page.evaluate("window.__xss") is None, f"{label}: XSS executed in Tab 1"

                # Restore vulnerable fixture for Tab 2 & Tab 3 verification
                page.locator("#fixture-vuln-saas").click()
                assert page.locator("#audit-verdict-kpi").inner_text().strip() == "BLOCK"

                # Tab 2: Multi-Tenant Access Matrix
                page.locator("#tab-matrix").click()
                vuln_score_text = page.locator("#matrix-score-kpi").inner_text().strip()
                vuln_score = int(vuln_score_text.split("/")[0].strip())
                assert vuln_score < 30, f"{label}: expected vulnerable matrix score <30, got {vuln_score}"
                assert page.locator("#matrix-verdict-kpi").inner_text().strip() == "BLOCK"
                assert page.evaluate("window.__xss") is None, f"{label}: XSS executed in Tab 2"

                page.locator("#btn-matrix-hardened").click()
                assert page.locator("#matrix-score-kpi").inner_text().strip() == "100 / 100"
                assert page.locator("#matrix-verdict-kpi").inner_text().strip() == "PASS"

                # Switch back to vulnerable and test Tab 3 Auto-Fix + Live Re-Audit
                page.locator("#btn-matrix-vuln").click()
                page.locator("#tab-fix").click()
                fix_sql = page.locator("#fix-sql-preview").inner_text()
                pgtap_sql = page.locator("#pgtap-sql-preview").inner_text()
                assert "ENABLE ROW LEVEL SECURITY;" in fix_sql
                assert "SELECT plan(" in pgtap_sql
                page.locator("#btn-apply-fix-reaudit").click()
                page.locator("#tab-matrix").click()
                assert page.locator("#matrix-score-kpi").inner_text().strip() == "100 / 100"
                assert page.locator("#matrix-verdict-kpi").inner_text().strip() == "PASS"

                # Tab 4: Customizable Plans (4/4 live Polar.sh checkout links, 0 pending-mint)
                page.locator("#tab-plans").click()
                assert page.locator('[data-polar-status="pending-mint"]').count() == 0, f"{label}: pending-mint still in DOM"
                polar_anchors = page.evaluate(
                    """() => Array.from(document.querySelectorAll('a[href^="https://buy.polar.sh/"]'))
                      .map((a) => ({
                        href: a.getAttribute('href'),
                        target: a.getAttribute('target') || '',
                        rel: a.getAttribute('rel') || '',
                      }))"""
                )
                expected_polar = {
                    "https://buy.polar.sh/polar_cl_OVNEGzC96d6FzcPV8SMUrbC2HaRVMhDSrXB7L2Rpz8g",
                    "https://buy.polar.sh/polar_cl_X941p5Y3WvmzkG0mow3hwUTpqdRVya0BnrQSc0FRfWF",
                    "https://buy.polar.sh/polar_cl_RpetNsleWCiEJzyfABqnu1jQrxXwTN5oM3pLE2R9dO5",
                    "https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC",
                }
                assert {a["href"] for a in polar_anchors} == expected_polar, f"{label}: Polar anchors mismatch {polar_anchors}"
                for a in polar_anchors:
                    assert a["target"] == "_blank" and "noopener" in a["rel"] and "noreferrer" in a["rel"], f"{label}: unsafe Polar link {a}"
                assert page.locator('a[href="https://polar.sh/ngrey9-studio/portal"]').count() >= 2

                overflow_after = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
                assert overflow_after <= 1, f"{label}: post-interaction overflow {overflow_after}px"

                # Legal pages HTTP 200 & 0 errors
                for legal in ["privacy.html", "terms.html", "refund.html"]:
                    resp = page.goto(f"{base_url}{legal}", wait_until="networkidle")
                    assert resp is not None and resp.status == 200, f"{label}: {legal} HTTP != 200"

                assert len(console_errs) == 0, f"{label}: console errors {console_errs}"
                assert len(page_errs) == 0, f"{label}: page errors {page_errs}"
                assert len(failed_reqs) == 0, f"{label}: failed requests {failed_reqs}"
                print(f"[PASS] {label}: 0px overflow, 4/4 interactive tabs, XSS=None, 3/3 legal pages 200, 0 errors")
                page.close()
            browser.close()
        httpd.shutdown()


if __name__ == "__main__":
    main()
