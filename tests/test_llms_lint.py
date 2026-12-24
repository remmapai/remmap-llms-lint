"""Unit tests for remmap-llms-lint (spec checks, mocked HTTP, SSRF guard, formats, CLI)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SRC_DIR = TESTS_DIR.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from remmap_llms_lint.cli import llms_url_for, main as cli_main  # noqa: E402
from remmap_llms_lint.lint import analyze, estimate_tokens  # noqa: E402
from remmap_llms_lint.ssrf import SSRFError, is_blocked_ip, validate_url  # noqa: E402

GOOD = """# Example Project

> A short summary of the project.

Some details about the project.

## Docs

- [Quick start](https://example.com/quickstart.md): How to begin
- [API reference](/api.md): All endpoints

## Optional

- [Changelog](https://example.com/changelog.md)
"""

ROUTES: dict[str, tuple[int, str, bytes, dict]] = {}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence
        pass

    def _serve(self, head: bool):
        path = self.path
        if path in ROUTES:
            status, ctype, body, extra = ROUTES[path]
        elif path.startswith("/redirect-private"):
            status, ctype, body, extra = 302, "text/plain", b"", {"Location": "http://169.254.169.254/latest/meta-data"}
        elif path.startswith("/redirect-local"):
            status, ctype, body, extra = 302, "text/plain", b"", {"Location": "/llms.txt"}
        else:
            status, ctype, body, extra = 404, "text/plain", b"not found", {}
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in extra.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def do_GET(self):
        self._serve(False)

    def do_HEAD(self):
        self._serve(True)


class _Server:
    def __enter__(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *a):
        self.server.shutdown()
        self.server.server_close()


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli_main(list(argv))
    return rc, out.getvalue(), err.getvalue()


def ids(res, severity=None):
    return [f.id for f in res.findings if severity is None or f.severity == severity]


class TestSpecChecks(unittest.TestCase):
    def test_good_file_has_no_errors_or_warnings(self):
        res = analyze(GOOD, source_url="https://example.com/llms.txt")
        self.assertEqual(ids(res, "error"), [])
        self.assertEqual(ids(res, "warning"), [])
        self.assertEqual(res.title, "Example Project")
        self.assertTrue(res.has_summary)
        self.assertEqual(res.sections, ["Docs", "Optional"])
        self.assertEqual(res.stats["file_list_links"], 3)

    def test_relative_link_resolved_against_source(self):
        res = analyze(GOOD, source_url="https://example.com/llms.txt")
        rel = [l for l in res.links if l.url == "/api.md"][0]
        self.assertEqual(rel.resolved, "https://example.com/api.md")

    def test_base_url_directive_wins(self):
        text = GOOD.replace("Some details", "Base URL: https://docs.example.org/guide/\n\nSome details")
        res = analyze(text, source_url="https://example.com/llms.txt")
        rel = [l for l in res.links if l.url == "/api.md"][0]
        self.assertEqual(rel.resolved, "https://docs.example.org/api.md")

    def test_bom_is_ignored(self):
        res = analyze("\ufeff" + GOOD)
        self.assertNotIn("h1-not-first", ids(res))
        self.assertEqual(res.title, "Example Project")

    def test_missing_h1(self):
        res = analyze("Just text\n\n## Docs\n- [A](https://example.com/a)\n")
        self.assertIn("h1-missing", ids(res, "error"))

    def test_multiple_h1(self):
        res = analyze(GOOD + "\n# Second title\n")
        self.assertIn("h1-multiple", ids(res, "error"))

    def test_content_before_h1(self):
        res = analyze("intro line\n\n" + GOOD)
        self.assertIn("h1-not-first", ids(res, "error"))

    def test_h1_inside_code_fence_ignored(self):
        res = analyze(GOOD + "\n## Examples\n\n" + chr(96) * 3 + "md\n# not a title\n" + chr(96) * 3 + "\n\n- [Ex](https://example.com/ex)\n")
        self.assertNotIn("h1-multiple", ids(res))

    def test_missing_summary_is_warning(self):
        res = analyze("# Title\n\n## Docs\n- [A](https://example.com/a)\n")
        self.assertIn("summary-missing", ids(res, "warning"))
        self.assertEqual(ids(res, "error"), [])

    def test_malformed_link(self):
        res = analyze("# T\n\n> s\n\n## Docs\n- [Broken](https://example.com/x extra\n")
        self.assertIn("link-malformed", ids(res, "error"))

    def test_empty_link_url_and_title(self):
        res = analyze("# T\n\n> s\n\n## Docs\n- [No url]()\n- [](https://example.com/a)\n")
        self.assertIn("link-empty-url", ids(res, "error"))
        self.assertIn("link-empty-title", ids(res, "error"))

    def test_unsupported_scheme(self):
        res = analyze("# T\n\n> s\n\n## Docs\n- [JS](javascript:alert(1))\n")
        self.assertIn("link-scheme", ids(res, "error"))

    def test_url_with_parentheses(self):
        res = analyze("# T\n\n> s\n\n## Docs\n- [Wiki](https://example.com/wiki/Foo_(bar)): ok\n")
        self.assertEqual(ids(res, "error"), [])
        self.assertNotIn("link-trailing-text", ids(res))

    def test_duplicate_urls(self):
        res = analyze("# T\n\n> s\n\n## Docs\n- [A](https://example.com/a)\n- [B](https://EXAMPLE.com/a/)\n")
        self.assertIn("link-duplicate", ids(res, "warning"))

    def test_duplicates_in_optional_allowed(self):
        res = analyze("# T\n\n> s\n\n## Docs\n- [A](https://example.com/a)\n\n## Optional\n- [A2](https://example.com/a)\n")
        self.assertNotIn("link-duplicate", ids(res))

    def test_empty_and_duplicate_sections(self):
        res = analyze("# T\n\n> s\n\n## Docs\n- [A](https://example.com/a)\n\n## Empty\n\n## Docs\n- [B](https://example.com/b)\n")
        self.assertIn("section-empty", ids(res, "warning"))
        self.assertIn("section-duplicate", ids(res, "warning"))

    def test_placeholder_text(self):
        res = analyze("# T\n\n> s\n\n## Docs\n- [Guide](https://example.com/g): TODO write description\n\nLorem ipsum dolor.\n")
        self.assertGreaterEqual(ids(res, "warning").count("placeholder-text"), 2)

    def test_non_link_list_items_warn(self):
        res = analyze("# T\n\n> s\n\n## Discovery\n- GET /health   Health check\n")
        self.assertIn("list-item-not-link", ids(res, "warning"))
        self.assertIn("no-file-list-links", ids(res, "warning"))
        self.assertEqual(ids(res, "error"), [])

    def test_empty_file(self):
        res = analyze("   \n")
        self.assertIn("file-empty", ids(res, "error"))

    def test_token_estimate(self):
        self.assertEqual(estimate_tokens("a" * 40), 10)


class TestSSRFProtection(unittest.TestCase):
    def test_blocked_ip_ranges(self):
        for ip in ("127.0.0.1", "::1", "10.0.0.1", "172.16.5.4", "192.168.1.10", "169.254.169.254",
                   "100.64.0.1", "100.127.255.254", "0.0.0.0", "224.0.0.1", "::ffff:127.0.0.1", "fd00::1"):
            self.assertTrue(is_blocked_ip(ip)[0], ip)

    def test_public_ip_allowed(self):
        for ip in ("8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"):
            self.assertFalse(is_blocked_ip(ip)[0], ip)

    def test_literal_private_urls_blocked(self):
        for url in ("http://127.0.0.1/llms.txt", "http://[::1]/llms.txt", "https://10.1.2.3/llms.txt",
                    "http://192.168.0.5/llms.txt", "http://100.64.1.1/llms.txt", "http://169.254.169.254/"):
            with self.assertRaises(SSRFError, msg=url):
                validate_url(url)

    def test_localhost_name_blocked(self):
        with self.assertRaises(SSRFError):
            validate_url("http://localhost:8080/llms.txt")

    def test_http_scheme_allowed_for_public_ip(self):
        self.assertEqual(validate_url("http://8.8.8.8/llms.txt"), "http://8.8.8.8/llms.txt")
        self.assertEqual(validate_url("https://8.8.8.8/llms.txt"), "https://8.8.8.8/llms.txt")

    def test_non_http_scheme_rejected(self):
        for url in ("file:///etc/passwd", "ftp://example.com/llms.txt", "gopher://example.com/"):
            with self.assertRaises(SSRFError):
                validate_url(url)

    def test_allow_private_opt_in(self):
        self.assertEqual(validate_url("http://127.0.0.1:9/llms.txt", allow_private=True), "http://127.0.0.1:9/llms.txt")

    def test_cli_blocks_loopback_by_default(self):
        rc, _, err = run_cli("http://127.0.0.1:9/llms.txt")
        self.assertEqual(rc, 2)
        self.assertIn("SSRF", err)


class TestCliLocalFiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        (self.dir / "llms.txt").write_text(GOOD, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_pass_exit_zero_and_directory_target(self):
        rc, out, _ = run_cli(str(self.dir / "llms.txt"))
        self.assertEqual(rc, 0)
        self.assertIn("Result: PASS", out)
        rc, out, _ = run_cli(str(self.dir))
        self.assertEqual(rc, 0)

    def test_json_output(self):
        rc, out, _ = run_cli(str(self.dir), "--format", "json")
        data = json.loads(out)
        self.assertEqual(data["tool"], "remmap-llms-lint")
        self.assertEqual(data["status"], "pass")
        self.assertEqual(data["documents"][0]["title"], "Example Project")

    def test_markdown_output(self):
        rc, out, _ = run_cli(str(self.dir / "llms.txt"), "--format", "markdown")
        self.assertIn("## llms.txt lint report", out)
        self.assertIn("https://remmap.com/tools", out)

    def test_error_exit_one_and_github_annotations(self):
        (self.dir / "bad.txt").write_text("no title\n- [x](javascript:alert(1))\n", encoding="utf-8")
        rc, out, _ = run_cli(str(self.dir / "bad.txt"), "--format", "github")
        self.assertEqual(rc, 1)
        self.assertIn("::error file=", out)

    def test_strict_turns_warnings_into_failure(self):
        (self.dir / "warn.txt").write_text("# Title\n\n## Docs\n- [A](https://example.com/a)\n", encoding="utf-8")
        self.assertEqual(run_cli(str(self.dir / "warn.txt"))[0], 0)
        rc, out, _ = run_cli(str(self.dir / "warn.txt"), "--strict", "--format", "github")
        self.assertEqual(rc, 1)
        self.assertIn("::error file=", out)

    def test_max_tokens_budget(self):
        self.assertEqual(run_cli(str(self.dir / "llms.txt"), "--max-tokens", "10000")[0], 0)
        rc, out, _ = run_cli(str(self.dir / "llms.txt"), "--max-tokens", "5")
        self.assertEqual(rc, 1)
        self.assertIn("token-budget", out)

    def test_max_bytes_budget(self):
        rc, out, _ = run_cli(str(self.dir / "llms.txt"), "--max-bytes", "10")
        self.assertEqual(rc, 1)
        self.assertIn("byte-budget", out)

    def test_missing_file_exit_two(self):
        rc, _, err = run_cli(str(self.dir / "missing.txt"))
        self.assertEqual(rc, 2)
        self.assertIn("not found", err)

    def test_invalid_flag_exit_two(self):
        rc, _, err = run_cli(str(self.dir / "llms.txt"), "--max-tokens", "0")
        self.assertEqual(rc, 2)
        with self.assertRaises(SystemExit) as cm:
            run_cli(str(self.dir / "llms.txt"), "--bogus")
        self.assertEqual(cm.exception.code, 2)
        rc, _, err = run_cli(str(self.dir / "llms.txt"), "--timeout", "-1")
        self.assertEqual(rc, 2)

    def test_output_file(self):
        out_path = self.dir / "reports" / "r.json"
        rc, _, _ = run_cli(str(self.dir / "llms.txt"), "--format", "json", "--output", str(out_path))
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out_path.read_text())["status"], "pass")

    def test_include_full(self):
        (self.dir / "llms-full.txt").write_text(GOOD, encoding="utf-8")
        rc, out, _ = run_cli(str(self.dir), "--include-full", "--format", "json")
        self.assertEqual(len(json.loads(out)["documents"]), 2)

    def test_site_url_mapping(self):
        self.assertEqual(llms_url_for("https://example.com"), "https://example.com/llms.txt")
        self.assertEqual(llms_url_for("http://example.com/"), "http://example.com/llms.txt")
        self.assertEqual(llms_url_for("https://example.com/docs"), "https://example.com/docs/llms.txt")
        self.assertEqual(llms_url_for("https://example.com/llms-full.txt"), "https://example.com/llms-full.txt")


class TestMockedHttp(unittest.TestCase):
    def setUp(self):
        ROUTES.clear()
        ROUTES["/llms.txt"] = (200, "text/plain; charset=utf-8", GOOD.encode(), {"Last-Modified": "Wed, 02 Dec 2026 10:00:00 GMT"})
        ROUTES["/llms-full.txt"] = (200, "text/plain", GOOD.encode(), {})
        ROUTES["/quickstart.md"] = (200, "text/markdown", b"# quick", {"Last-Modified": "Tue, 22 Dec 2026 10:00:00 GMT"})
        ROUTES["/api.md"] = (200, "text/markdown", b"# api", {})
        ROUTES["/changelog.md"] = (200, "text/markdown", b"# log", {})
        ROUTES["/html/llms.txt"] = (200, "text/html", b"<!DOCTYPE html><html><body>Not found</body></html>", {})

    def test_fetch_http_url_allowed(self):
        with _Server() as s:
            rc, out, err = run_cli(s.base + "/llms.txt", "--allow-private")
            self.assertEqual(rc, 0, out + err)

    def test_site_root_resolves_to_llms_txt(self):
        with _Server() as s:
            rc, out, _ = run_cli(s.base, "--allow-private", "--include-full", "--format", "json")
            self.assertEqual(rc, 0, out)
            docs = json.loads(out)["documents"]
            self.assertEqual([d["kind"] for d in docs], ["llms.txt", "llms-full.txt"])

    def test_full_flag(self):
        with _Server() as s:
            rc, out, _ = run_cli(s.base, "--allow-private", "--full", "--format", "json")
            self.assertEqual(json.loads(out)["documents"][0]["kind"], "llms-full.txt")

    def test_redirect_followed(self):
        with _Server() as s:
            rc, out, err = run_cli(s.base + "/redirect-local", "--allow-private")
            self.assertEqual(rc, 0, out + err)

    def test_redirect_to_loopback_blocked_by_default(self):
        with _Server() as s:
            ROUTES["/redirect-private"] = (302, "text/plain", b"", {"Location": s.base + "/llms.txt"})
            rc, _, err = run_cli(s.base + "/redirect-private")
            self.assertEqual(rc, 2)
            self.assertIn("SSRF", err)

    def test_404_exit_two(self):
        with _Server() as s:
            rc, _, err = run_cli(s.base + "/missing.txt", "--allow-private")
            self.assertEqual(rc, 2)
            self.assertIn("404", err)

    def test_html_response_is_error(self):
        with _Server() as s:
            rc, out, _ = run_cli(s.base + "/html/llms.txt", "--allow-private")
            self.assertEqual(rc, 1)
            self.assertIn("content-type-html", out)

    def test_check_links_all_live(self):
        with _Server() as s:
            ROUTES["/llms.txt"] = (200, "text/plain", GOOD.replace("https://example.com/", s.base + "/").encode(), {})
            rc, out, _ = run_cli(s.base + "/llms.txt", "--allow-private", "--check-links", "--format", "json")
            self.assertEqual(rc, 0, out)
            self.assertEqual(json.loads(out)["documents"][0]["stats"]["links_broken"], 0)

    def test_check_links_broken(self):
        with _Server() as s:
            body = GOOD.replace("https://example.com/quickstart.md", s.base + "/gone.md").replace("https://example.com/", s.base + "/")
            ROUTES["/llms.txt"] = (200, "text/plain", body.encode(), {})
            rc, out, _ = run_cli(s.base + "/llms.txt", "--allow-private", "--check-links")
            self.assertEqual(rc, 1)
            self.assertIn("link-broken", out)

    def test_link_check_ssrf_blocks_private_targets(self):
        from remmap_llms_lint.fetch import check_link
        for url in ("http://169.254.169.254/latest", "http://10.0.0.1/", "http://127.0.0.1/", "http://100.64.0.1/"):
            status, detail = check_link(url, timeout=2)
            self.assertIsNone(status, url)
            self.assertIn("blocked by SSRF protection", detail)

    def test_staleness_detects_newer_linked_page(self):
        with _Server() as s:
            ROUTES["/llms.txt"] = (200, "text/plain", GOOD.replace("https://example.com/", s.base + "/").encode(),
                                   {"Last-Modified": "Wed, 02 Dec 2026 10:00:00 GMT"})
            rc, out, _ = run_cli(s.base + "/llms.txt", "--allow-private", "--check-staleness")
            self.assertEqual(rc, 0, out)
            self.assertIn("stale-content", out)

    def test_staleness_sitemap(self):
        with _Server() as s:
            ROUTES["/llms.txt"] = (200, "text/plain", b"# T\n\n> s\n\n## Docs\n- [A](https://example.org/a)\n",
                                   {"Last-Modified": "Wed, 02 Dec 2026 10:00:00 GMT"})
            ROUTES["/sitemap.xml"] = (200, "application/xml",
                                      b'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://x/</loc><lastmod>2026-12-23</lastmod></url></urlset>', {})
            rc, out, _ = run_cli(s.base + "/llms.txt", "--allow-private", "--check-staleness", "--stale-days", "7")
            self.assertIn("sitemap.xml newest lastmod 2026-12-23", out)


if __name__ == "__main__":
    unittest.main()
