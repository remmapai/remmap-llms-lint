"""Command-line interface for remmap-llms-lint."""

from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse, urlunparse

from . import __version__
from .fetch import FetchError, check_link, fetch
from .lint import (
    LintResult,
    analyze,
    check_budget,
    parse_sitemap_lastmods,
    sitemap_children,
)
from .report import build_report, render
from .ssrf import SSRFError

LLMS_NAMES = ("llms.txt", "llms-full.txt")


class UsageError(Exception):
    pass


def is_url(target: str) -> bool:
    return urlparse(target).scheme in ("http", "https") or target.startswith(("http://", "https://"))


def llms_url_for(url: str, name: str = "llms.txt") -> str:
    """Map a site URL to its llms.txt URL; keep explicit llms file URLs."""
    p = urlparse(url)
    if p.path.rsplit("/", 1)[-1] in LLMS_NAMES:
        return url
    path = p.path if p.path.endswith("/") else p.path + "/"
    return urlunparse((p.scheme, p.netloc, path + name, "", "", ""))


def sibling_full_url(url: str) -> str:
    p = urlparse(url)
    base = p.path.rsplit("/", 1)[0] + "/"
    return urlunparse((p.scheme, p.netloc, base + "llms-full.txt", "", p.query, ""))


def origin_of(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def decode(body: bytes) -> tuple[str, bool]:
    try:
        return body.decode("utf-8-sig"), True
    except UnicodeDecodeError:
        return body.decode("utf-8", errors="replace"), False


def load_documents(args) -> list[dict]:
    """Return [{'source','kind','text','file','url','last_modified','content_type','status'}]."""
    target = args.target
    docs: list[dict] = []

    def read_file(path: Path) -> dict:
        if not path.exists():
            raise UsageError(f"File not found: {path}")
        if path.is_dir():
            raise UsageError(f"{path} is a directory without llms.txt.")
        data = path.read_bytes()
        text, ok = decode(data)
        kind = "llms-full.txt" if path.name == "llms-full.txt" else "llms.txt"
        return {"source": str(path), "kind": kind, "text": text, "utf8": ok, "file": str(path),
                "url": None, "last_modified": datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc),
                "content_type": None}

    def read_url(url: str, *, optional: bool = False) -> dict | None:
        res = fetch(url, timeout=args.timeout, allow_private=args.allow_private)
        if res.status == 404 and optional:
            return None
        if res.status >= 400:
            raise FetchError(f"{url} returned HTTP {res.status}.")
        text, ok = decode(res.body)
        name = urlparse(res.final_url).path.rsplit("/", 1)[-1]
        kind = "llms-full.txt" if name == "llms-full.txt" else "llms.txt"
        return {"source": url, "kind": kind, "text": text, "utf8": ok, "file": None, "url": res.final_url,
                "last_modified": res.last_modified, "content_type": res.header("content-type"),
                "final_url": res.final_url, "redirects": res.redirects}

    if is_url(target):
        primary = llms_url_for(target, "llms-full.txt" if args.full else "llms.txt")
        if args.full and urlparse(target).path.rsplit("/", 1)[-1] == "llms.txt":
            primary = sibling_full_url(target)
        doc = read_url(primary)
        docs.append(doc)
        if args.include_full and doc["kind"] != "llms-full.txt":
            full = read_url(sibling_full_url(doc["url"]), optional=True)
            if full:
                docs.append(full)
        return docs

    path = Path(target)
    if path.is_dir():
        main = path / ("llms-full.txt" if args.full else "llms.txt")
        docs.append(read_file(main))
        if args.include_full and not args.full and (path / "llms-full.txt").exists():
            docs.append(read_file(path / "llms-full.txt"))
        return docs
    if not path.exists() and "://" in target:
        raise UsageError(f"Unsupported URL scheme in '{target}'; use http or https.")
    docs.append(read_file(path))
    if args.include_full and path.name == "llms.txt" and (path.parent / "llms-full.txt").exists():
        docs.append(read_file(path.parent / "llms-full.txt"))
    return docs


def run_link_checks(doc: dict, res: LintResult, args) -> None:
    links = []
    seen = set()
    for l in res.links:
        if l.resolved and l.resolved not in seen:
            seen.add(l.resolved)
            links.append(l)
    unresolved = [l for l in res.links if not l.resolved and not urlparse(l.url).scheme]
    if unresolved and not doc.get("url") and not res.base_url and not args.base_url:
        res.add("link-relative-unresolved", "info",
                f"{len(unresolved)} relative link(s) cannot be checked without a source URL; pass --base-url.")
    if args.max_links and len(links) > args.max_links:
        res.add("link-check-limited", "info", f"Checking the first {args.max_links} of {len(links)} links (--max-links).")
        links = links[: args.max_links]
    if not links:
        res.stats["links_checked"] = 0
        return

    def work(link):
        return link, check_link(link.resolved, timeout=args.timeout, allow_private=args.allow_private)

    broken = 0
    with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
        results = list(pool.map(work, links))
    for link, (status, detail) in results:
        if status is not None and status < 400:
            continue
        broken += 1
        sev = "warning" if link.optional else "error"
        res.add("link-broken", sev, f"Link '{link.title}' -> {link.resolved}: {detail}.", link.line)
    res.stats["links_checked"] = len(links)
    res.stats["links_broken"] = broken
    if broken == 0:
        res.add("links-live", "info", f"All {len(links)} checked link(s) are reachable.")


def run_staleness(doc: dict, res: LintResult, args) -> None:
    ref = doc.get("last_modified")
    if ref is None:
        res.add("staleness-unknown", "info", "No Last-Modified time available for this document; staleness not evaluated.")
        return
    ref_label = "Last-Modified" if doc.get("url") else "file modification time"
    threshold = timedelta(days=args.stale_days)
    newer: list[str] = []

    base_url = doc.get("url")
    if base_url:
        sm_url = origin_of(base_url) + "/sitemap.xml"
        try:
            sm = fetch(sm_url, timeout=args.timeout, allow_private=args.allow_private)
            if sm.status < 400:
                mods = parse_sitemap_lastmods(sm.body)
                for child in sitemap_children(sm.body)[:5]:
                    try:
                        c = fetch(child, timeout=args.timeout, allow_private=args.allow_private)
                        if c.status < 400:
                            mods.extend(parse_sitemap_lastmods(c.body))
                    except (FetchError, SSRFError):
                        continue
                if mods:
                    newest = max(mods)
                    res.stats["sitemap_newest_lastmod"] = newest.date().isoformat()
                    if newest - ref > threshold:
                        newer.append(f"sitemap.xml newest lastmod {newest.date().isoformat()}")
                else:
                    res.add("staleness-sitemap", "info", "sitemap.xml has no <lastmod> dates.")
            else:
                res.add("staleness-sitemap", "info", f"{sm_url} returned HTTP {sm.status}.")
        except (FetchError, SSRFError) as exc:
            res.add("staleness-sitemap", "info", f"Could not read sitemap.xml: {exc}")

    targets = []
    seen = set()
    for l in res.links:
        if l.resolved and l.resolved not in seen and not l.optional:
            seen.add(l.resolved)
            targets.append(l.resolved)
    targets = targets[: args.max_links or len(targets)]

    def head(u):
        try:
            r = fetch(u, method="HEAD", timeout=args.timeout, allow_private=args.allow_private)
            return u, r.last_modified
        except (FetchError, SSRFError):
            return u, None

    checked = 0
    if targets:
        with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
            for u, lm in pool.map(head, targets):
                if lm is None:
                    continue
                checked += 1
                if lm - ref > threshold:
                    newer.append(f"{u} modified {lm.date().isoformat()}")
    res.stats["linked_last_modified_checked"] = checked
    res.stats["reference_modified"] = ref.astimezone(timezone.utc).isoformat()
    if newer:
        shown = "; ".join(newer[:5]) + (f"; and {len(newer) - 5} more" if len(newer) > 5 else "")
        res.add("stale-content", "warning",
                f"Content newer than the {kind_label(doc)} {ref_label} ({ref.date().isoformat()}) by more than {args.stale_days} day(s): {shown}.")
    else:
        res.add("staleness", "info",
                f"No linked page or sitemap entry is newer than the {ref_label} ({ref.date().isoformat()}) by more than {args.stale_days} day(s).")


def kind_label(doc: dict) -> str:
    return doc["kind"]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="remmap-llms-lint",
        description="Lint llms.txt and llms-full.txt files (local paths or public http/https URLs) for llmstxt.org structure, link health, size budgets, and freshness.",
    )
    p.add_argument("target", help="Local llms.txt file or directory, or a public http/https URL (a site URL resolves to /llms.txt).")
    p.add_argument("--full", action="store_true", help="Check llms-full.txt instead of llms.txt when the target is a site URL or directory.")
    p.add_argument("--include-full", action="store_true", help="Also check llms-full.txt alongside llms.txt when it exists.")
    p.add_argument("--max-tokens", type=int, default=None, help="Fail if the estimated token count (~4 chars/token) exceeds this budget.")
    p.add_argument("--max-bytes", type=int, default=None, help="Fail if the file size in bytes exceeds this budget.")
    p.add_argument("--check-links", action="store_true", help="Check that linked URLs are reachable (HEAD, falling back to GET).")
    p.add_argument("--check-staleness", action="store_true", help="Compare the document's Last-Modified (or file mtime) with sitemap.xml lastmod dates and linked pages' Last-Modified.")
    p.add_argument("--stale-days", type=int, default=7, help="Grace period in days for --check-staleness (default: 7).")
    p.add_argument("--base-url", default=None, help="Base URL used to resolve relative links in local files.")
    p.add_argument("--max-links", type=int, default=200, help="Maximum number of links to check over the network (default: 200).")
    p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds (default: 10).")
    p.add_argument("--concurrency", type=int, default=8, help="Parallel network requests for link and staleness checks (default: 8).")
    p.add_argument("--allow-private", action="store_true", help="Allow loopback, private, link-local, and Tailscale (100.64.0.0/10) addresses.")
    p.add_argument("--strict", action="store_true", help="Treat warnings as failures (exit code 1).")
    p.add_argument("--format", choices=("text", "json", "markdown", "github"), default="text", help="Output format (default: text).")
    p.add_argument("--output", default=None, help="Optional file path to write the rendered report.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # ensure usage errors exit 2 (argparse default) and stay on stderr
        super().error(message)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    for name in ("max_tokens", "max_bytes", "max_links"):
        v = getattr(args, name)
        if v is not None and v <= 0:
            print(f"Error: --{name.replace('_', '-')} must be positive.", file=sys.stderr)
            return 2
    if args.timeout <= 0 or args.concurrency <= 0 or args.stale_days < 0:
        print("Error: --timeout and --concurrency must be positive; --stale-days cannot be negative.", file=sys.stderr)
        return 2
    if args.base_url and not is_url(args.base_url):
        print("Error: --base-url must be an http or https URL.", file=sys.stderr)
        return 2

    try:
        docs = load_documents(args)
    except SSRFError as exc:
        print(f"SSRF protection blocked target: {exc}", file=sys.stderr)
        return 2
    except (FetchError, UsageError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    documents = []
    for doc in docs:
        source_url = doc.get("url") or args.base_url
        res = analyze(doc["text"], source_url=source_url, kind=doc["kind"])
        if not doc.get("utf8", True):
            res.add("encoding", "error", "File is not valid UTF-8.")
        ctype = (doc.get("content_type") or "").lower()
        if doc.get("url") and ("text/html" in ctype or doc["text"].lstrip()[:15].lower().startswith(("<!doctype html", "<html"))):
            res.add("content-type-html", "error", f"The URL returned HTML ({ctype or 'unknown content type'}), not a plain-text llms file.")
        elif doc.get("url") and ctype and not any(t in ctype for t in ("text/plain", "text/markdown", "text/x-markdown", "octet-stream")):
            res.add("content-type", "warning", f"Unexpected Content-Type '{ctype}' (expected text/plain or text/markdown).")
        if doc.get("redirects"):
            res.add("redirected", "info", f"Request was redirected to {doc.get('final_url')}.")
        check_budget(res, max_tokens=args.max_tokens, max_bytes=args.max_bytes)
        if args.check_links:
            run_link_checks(doc, res, args)
        if args.check_staleness:
            run_staleness(doc, res, args)
        documents.append({
            "source": doc["source"],
            "kind": doc["kind"],
            "file": doc.get("file"),
            "title": res.title,
            "has_summary": res.has_summary,
            "base_url": res.base_url,
            "sections": res.sections,
            "stats": res.stats,
            "findings": [f.to_dict() for f in res.findings],
        })

    report = build_report(args.target, documents, strict=args.strict)
    rendered = render(report, args.format)
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 1 if report["status"] == "fail" else 0
