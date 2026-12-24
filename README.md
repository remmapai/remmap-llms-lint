# remmap-llms-lint

[![CI](https://github.com/remmapai/remmap-llms-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/remmapai/remmap-llms-lint/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/remmap-llms-lint.svg)](https://pypi.org/project/remmap-llms-lint/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Ftools-0b7285.svg)](https://remmap.com/tools)

Zero-dependency Python 3.10+ CLI and GitHub Action that lints **/llms.txt** and **/llms-full.txt** files, locally or from any public **http** or **https** URL. It checks the [llmstxt.org](https://llmstxt.org/) structure, link formatting, duplicate URLs, placeholder content, size and token budgets, optional link health, and optional freshness.

Part of the open-source AI agent tooling ecosystem at [remmap.com/tools](https://remmap.com/tools). See how AI agents read your site at [remmap.com](https://remmap.com).

**More from RemMap:** [Tools](https://remmap.com/tools) · [Threat feed](https://remmap.com/threats) · [Crosswalk drift report](https://remmap.com/reports/crosswalk-drift) · [remmap.com](https://remmap.com)

## Quick Start

Install from PyPI (Python 3.10+, zero external dependencies):

```bash
pip install remmap-llms-lint
```

On macOS/Linux you can also install with Homebrew, and on Windows with Scoop:

~~~bash
brew install remmapai/tap/remmap-llms-lint
~~~

~~~powershell
scoop bucket add remmap https://github.com/remmapai/scoop-bucket
scoop install remmap/remmap-llms-lint
~~~


Lint a local file or a directory that contains llms.txt:

```bash
remmap-llms-lint llms.txt
remmap-llms-lint ./public
```

Lint a live site. A site URL resolves to /llms.txt, and explicit llms.txt or llms-full.txt URLs are used as given:

```bash
remmap-llms-lint https://remmap.com
remmap-llms-lint https://remmap.com/llms.txt --include-full --max-tokens 20000
```

Check linked URLs and freshness:

```bash
remmap-llms-lint https://example.com/llms.txt --check-links --check-staleness
```

## GitHub Action

```yaml
- uses: remmapai/remmap-llms-lint@v0.1.0
  with:
    target: llms.txt
    max-tokens: "20000"
    check-links: "true"
```

The action writes workflow annotations for every error and warning, adds a Markdown report to the job summary, and fails the step when lint errors are found (set fail-on-error: "false" to report only).

## Checks

| Check ID | Severity | What it verifies |
| --- | --- | --- |
| h1-missing, h1-empty, h1-not-first, h1-multiple | error | Exactly one H1 title, and it is the first content in the file. |
| summary-missing, summary-empty | warning | A blockquote summary (> ...) follows the H1 title (recommended by the spec). |
| section-empty, section-duplicate, section-title-empty | warning / error | H2 sections have titles and content, and titles are not repeated. |
| link-malformed, link-empty-title, link-empty-url, link-scheme | error | File-list items use well-formed - [Title](url): description links with http, https, mailto, or relative URLs. |
| link-trailing-text | warning | Notes after a link are separated by a colon. |
| link-duplicate | warning | The same URL is not listed twice outside the Optional section. |
| list-item-not-link, no-file-list-links | warning | List items inside H2 sections are Markdown links, as the spec describes. |
| placeholder-text | warning | TODO, TBD, lorem ipsum, template markers, and similar placeholder text. |
| content-type-html, encoding | error | A live URL returned HTML instead of a text file, or the file is not valid UTF-8. |
| token-budget, byte-budget | error | Estimated tokens (~4 characters per token) or bytes exceed --max-tokens / --max-bytes. |
| link-broken | error (warning in Optional) | With --check-links, a linked URL is unreachable or returns HTTP 4xx/5xx. |
| stale-content | warning | With --check-staleness, sitemap.xml lastmod dates or linked pages are newer than the file's Last-Modified (or local modification time) by more than --stale-days. |

Headings and lists inside fenced code blocks are ignored.

## CLI Options

| Option | Description |
| --- | --- |
| target | Local llms.txt file or directory, or a public http/https URL. |
| --full | Check llms-full.txt instead of llms.txt for a site URL or directory. |
| --include-full | Also check llms-full.txt when it exists. |
| --max-tokens N | Fail when the estimated token count exceeds N. |
| --max-bytes N | Fail when the file is larger than N bytes. |
| --check-links | Check that linked URLs are reachable (HEAD, falling back to GET). |
| --check-staleness | Compare freshness against sitemap.xml and linked pages. |
| --stale-days N | Grace period for --check-staleness (default: 7). |
| --base-url URL | Base URL for resolving relative links in local files. |
| --max-links N | Maximum links checked over the network (default: 200). |
| --timeout SECONDS | Per-request timeout (default: 10). |
| --concurrency N | Parallel network requests (default: 8). |
| --allow-private | Allow loopback, private, link-local, and Tailscale addresses. |
| --strict | Treat warnings as failures. |
| --format | text (default), json, markdown, or github (workflow annotations). |
| --output FILE | Write the report to a file as well as stdout. |
| --version | Print the version. |

## SSRF Protection

By default, live URL targets and every link or redirect checked over the network are resolved before connecting, and loopback, private RFC 1918, link-local, multicast, reserved, and CGNAT/Tailscale (100.64.0.0/10) addresses are blocked. Pass --allow-private only when intentionally checking local or private development servers. Local file paths are always read directly.

## Output Formats & Exit Codes

- --format text: human-readable terminal summary
- --format json: machine-readable JSON report (schema_version "1.0")
- --format markdown: Markdown table for $GITHUB_STEP_SUMMARY
- --format github: GitHub Actions workflow annotations (::error / ::warning with file and line)

Exit codes:
- 0: no errors (warnings are allowed unless --strict)
- 1: one or more errors found (or warnings with --strict)
- 2: invalid arguments, file not found, fetch failure, or SSRF block

## License

MIT. See [LICENSE](LICENSE).
