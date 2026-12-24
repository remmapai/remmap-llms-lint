"""Deterministic llms.txt / llms-full.txt checks (llmstxt.org structure)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

H1_RE = re.compile(r"^#\s+(.*?)\s*#*\s*$")
H2_RE = re.compile(r"^##\s+(.*?)\s*#*\s*$")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
LIST_RE = re.compile(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$")
QUOTE_RE = re.compile(r"^\s{0,3}>\s?(.*)$")
FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
BASE_URL_RE = re.compile(r"^\s*Base URL:\s*(\S+)\s*$", re.IGNORECASE)
LINK_RE = re.compile(r"\[([^\]]*)\]\(\s*<?((?:[^\s>()]|\([^()]*\)>?)*)(?:\s+\"[^\"]*\"|\s+'[^']*')?\s*\)(.*)$")
INLINE_LINK_RE = re.compile(r"\[([^\]]*)\]\(\s*<?((?:[^\s>()]|\([^()]*\)>?)*)(?:\s+\"[^\"]*\"|\s+'[^']*')?\s*\)")
PLACEHOLDER_RE = re.compile(
    r"\b(lorem ipsum|todo|tbd|fixme|placeholder|coming soon|your[- ]?(site|project|company)[- ]?name|"
    r"insert .{0,30} here|replace (this|me))\b|\{\{[^}]*\}\}|\[link title\]|\]\(https?://example\.com/?\)",
    re.IGNORECASE,
)
OPTIONAL_SECTION = "optional"


def _is_h1(ln: str) -> bool:
    s = ln.lstrip()
    return s.startswith("# ") or s.rstrip() == "#"


def _is_h2(ln: str) -> bool:
    s = ln.lstrip()
    return s.startswith("## ") or s.rstrip() == "##"


@dataclass
class Finding:
    id: str
    severity: str  # error | warning | info
    message: str
    line: int | None = None

    def to_dict(self) -> dict:
        return {"id": self.id, "severity": self.severity, "message": self.message, "line": self.line}


@dataclass
class Link:
    title: str
    url: str
    resolved: str | None
    line: int
    section: str | None
    optional: bool
    description: str = ""
    in_list: bool = True


@dataclass
class LintResult:
    findings: list[Finding] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    title: str | None = None
    has_summary: bool = False
    base_url: str | None = None
    sections: list[str] = field(default_factory=list)
    stats: dict = field(default_factory=dict)

    def add(self, id: str, severity: str, message: str, line: int | None = None) -> None:
        self.findings.append(Finding(id, severity, message, line))


def estimate_tokens(text: str) -> int:
    """Rough token estimate (~4 characters per token), rounded up."""
    return (len(text) + 3) // 4


def _strip_code_spans(s: str) -> str:
    return re.sub(r"`[^`]*`", "", s)


def resolve_link(url: str, base: str | None) -> str | None:
    if not url:
        return None
    parsed = urlparse(url)
    if parsed.scheme:
        return url if parsed.scheme in ("http", "https") else None
    if url.startswith("//"):
        return "https:" + url
    if base:
        return urljoin(base, url)
    return None


def normalize_url(url: str) -> str:
    p = urlparse(url)
    host = (p.hostname or "").lower()
    path = p.path or "/"
    if path != "/" and path.endswith("/"):
        path = path[:-1]
    port = f":{p.port}" if p.port and p.port not in (80, 443) else ""
    q = f"?{p.query}" if p.query else ""
    frag = f"#{p.fragment}" if p.fragment else ""
    return f"{p.scheme.lower()}://{host}{port}{path}{q}{frag}"


def analyze(text: str, *, source_url: str | None = None, kind: str = "llms.txt") -> LintResult:
    """Parse and check llms.txt content. Network checks are done separately."""
    res = LintResult()
    if text.startswith("\ufeff"):
        text = text[1:]
    raw_bytes = len(text.encode("utf-8"))
    tokens = estimate_tokens(text)
    lines = text.splitlines()
    res.stats = {"bytes": raw_bytes, "chars": len(text), "lines": len(lines), "estimated_tokens": tokens}

    if not text.strip():
        res.add("file-empty", "error", f"{kind} is empty.")
        return res

    in_code = [False] * len(lines)
    fence: str | None = None
    for i, ln in enumerate(lines):
        m = FENCE_RE.match(ln)
        if fence is None and m:
            fence = m.group(1)[0]
            in_code[i] = True
            continue
        if fence is not None:
            in_code[i] = True
            if m and m.group(1)[0] == fence:
                fence = None
    if fence is not None:
        res.add("code-fence-unclosed", "warning", "A fenced code block is never closed.")

    content_idx = [i for i, ln in enumerate(lines) if ln.strip() and not in_code[i]]

    # --- H1 title -----------------------------------------------------------
    h1_lines = [i for i in content_idx if _is_h1(lines[i])]
    h1_start = h1_lines[0] if h1_lines else -1
    if not h1_lines:
        res.add("h1-missing", "error", "Missing required H1 title ('# Title').")
    else:
        res.title = H1_RE.match(lines[h1_start].lstrip()).group(1).strip() if H1_RE.match(lines[h1_start].lstrip()) else ""
        if not res.title:
            res.add("h1-empty", "error", "The H1 title is empty.", h1_start + 1)
        if content_idx and content_idx[0] != h1_start:
            res.add("h1-not-first", "error", "The H1 title must be the first content in the file.", content_idx[0] + 1)
        for extra in h1_lines[1:]:
            res.add("h1-multiple", "error", "Only one H1 title is allowed; use H2 for sections.", extra + 1)
        if PLACEHOLDER_RE.search(res.title or ""):
            res.add("placeholder-text", "warning", f"The H1 title looks like placeholder text: '{res.title}'.", h1_start + 1)

    # --- Blockquote summary ---------------------------------------------------
    summary_lines: list[int] = []
    if h1_lines:
        j = h1_start + 1
        while j < len(lines) and not lines[j].strip():
            j += 1
        while j < len(lines) and QUOTE_RE.match(lines[j]) and not in_code[j]:
            summary_lines.append(j)
            j += 1
        if summary_lines:
            res.has_summary = True
            if not any(QUOTE_RE.match(lines[k]).group(1).strip() for k in summary_lines):
                res.add("summary-empty", "warning", "The blockquote summary is empty.", summary_lines[0] + 1)
        else:
            res.add("summary-missing", "warning", "No blockquote summary ('> ...') after the H1 title (recommended).")

    # --- Base URL -------------------------------------------------------------
    for i in content_idx:
        m = BASE_URL_RE.match(lines[i])
        if m:
            res.base_url = m.group(1)
            if urlparse(res.base_url).scheme not in ("http", "https"):
                res.add("base-url-invalid", "warning", f"'Base URL:' value '{res.base_url}' is not an http(s) URL.", i + 1)
            break

    base = res.base_url if res.base_url and urlparse(res.base_url).scheme in ("http", "https") else source_url

    # --- Sections -------------------------------------------------------------
    sections: list[dict] = []
    current: dict | None = None
    for i in content_idx:
        ln = lines[i].lstrip() if lines[i].startswith(" ") and len(lines[i]) - len(lines[i].lstrip()) <= 3 else lines[i]
        if _is_h1(ln):
            continue
        if _is_h2(ln):
            m = H2_RE.match(ln)
            title = m.group(1).strip() if m else ""
            current = {"title": title, "line": i, "content": 0, "links": 0}
            sections.append(current)
            if not title:
                res.add("section-title-empty", "error", "An H2 section heading has no title.", i + 1)
            continue
        if current is not None:
            current["content"] += 1

    res.sections = [s["title"] for s in sections]

    seen_titles: dict[str, int] = {}
    for s in sections:
        key = s["title"].lower()
        if key and key in seen_titles:
            res.add("section-duplicate", "warning", f"Section '{s['title']}' appears more than once (first at line {seen_titles[key]}).", s["line"] + 1)
        elif key:
            seen_titles[key] = s["line"] + 1
        if s["content"] == 0:
            res.add("section-empty", "warning", f"Section '{s['title']}' is empty.", s["line"] + 1)
        if PLACEHOLDER_RE.search(s["title"]):
            res.add("placeholder-text", "warning", f"Section title '{s['title']}' looks like placeholder text.", s["line"] + 1)

    def section_for(i: int) -> dict | None:
        found = None
        for s in sections:
            if s["line"] < i:
                found = s
            else:
                break
        return found

    # --- Links ----------------------------------------------------------------
    seen_urls: dict[str, int] = {}
    non_link_items = 0
    placeholder_lines: set[int] = set()
    for i in content_idx:
        ln = lines[i]
        stripped = ln.lstrip() if len(ln) - len(ln.lstrip()) <= 3 else ln
        if _is_h1(stripped) or HEADING_RE.match(stripped) or QUOTE_RE.match(ln):
            continue
        sec = section_for(i)
        is_optional = bool(sec and sec["title"].strip().lower() == OPTIONAL_SECTION)
        lm = LIST_RE.match(ln)
        is_file_list_link = False
        if lm:
            body = lm.group(3).strip()
            if body.startswith("["):
                is_file_list_link = True
                linkm = LINK_RE.match(body)
                if not linkm:
                    res.add("link-malformed", "error", f"Malformed markdown link in list item: {body[:80]}", i + 1)
                    continue
                title, url, rest = linkm.group(1).strip(), linkm.group(2).strip(), linkm.group(3).strip()
                if not title:
                    res.add("link-empty-title", "error", "Link has an empty title.", i + 1)
                if not url:
                    res.add("link-empty-url", "error", f"Link '{title}' has an empty URL.", i + 1)
                desc = ""
                if rest:
                    if rest.startswith(":"):
                        desc = rest[1:].strip()
                    else:
                        res.add("link-trailing-text", "warning",
                                f"Text after link '{title}' should be separated by ':' (found '{rest[:40]}').", i + 1)
                scheme = urlparse(url).scheme.lower()
                if scheme and scheme not in ("http", "https", "mailto"):
                    res.add("link-scheme", "error", f"Link '{title}' uses unsupported scheme '{scheme}:'.", i + 1)
                resolved = resolve_link(url, base) if scheme != "mailto" else None
                res.links.append(Link(title, url, resolved, i + 1, sec["title"] if sec else None, is_optional, desc, True))
                if sec is not None:
                    sec["links"] += 1
                if PLACEHOLDER_RE.search(title) or PLACEHOLDER_RE.search(desc) or PLACEHOLDER_RE.search(body):
                    res.add("placeholder-text", "warning", f"Link '{title}' contains placeholder text.", i + 1)
                    placeholder_lines.add(i)
                if not is_optional and url:
                    key = normalize_url(resolved) if resolved else url
                    if key in seen_urls:
                        res.add("link-duplicate", "warning", f"Duplicate URL '{url}' (first at line {seen_urls[key]}).", i + 1)
                    else:
                        seen_urls[key] = i + 1
                continue
            if sec is not None:
                non_link_items += 1
                if non_link_items <= 5:
                    res.add("list-item-not-link", "warning",
                            f"List item in section '{sec['title']}' is not a markdown link '- [Title](url)': {body[:60]}", i + 1)
                elif non_link_items == 6:
                    res.add("list-item-not-link", "warning",
                            "More list items in H2 sections are not markdown links '- [Title](url)'.")
        if is_file_list_link:
            continue
        for im in INLINE_LINK_RE.finditer(_strip_code_spans(ln)):
            url = im.group(2).strip()
            res.links.append(Link(im.group(1).strip(), url, resolve_link(url, base), i + 1,
                                  sec["title"] if sec else None, is_optional, "", False))


    if sections and not any(l.in_list and l.section for l in res.links):
        res.add("no-file-list-links", "warning", "No H2 section contains markdown file-list links '- [Title](url)'.")
    if not sections:
        res.add("no-sections", "info", "The file has no H2 sections (allowed; H2 sections list further resources).")

    # --- Placeholders elsewhere ----------------------------------------------
    for i in content_idx:
        if i == h1_start or i in placeholder_lines:
            continue
        ln = lines[i]
        if PLACEHOLDER_RE.search(_strip_code_spans(ln)):
            res.add("placeholder-text", "warning", f"Possible placeholder text: {ln.strip()[:70]}", i + 1)

    res.stats.update({
        "sections": len(sections),
        "links": len(res.links),
        "file_list_links": sum(1 for l in res.links if l.in_list),
        "checkable_links": sum(1 for l in res.links if l.resolved),
        "non_link_list_items": non_link_items,
    })
    return res


def check_budget(res: LintResult, *, max_tokens: int | None, max_bytes: int | None) -> None:
    tokens = res.stats.get("estimated_tokens", 0)
    size = res.stats.get("bytes", 0)
    if max_tokens is not None:
        if tokens > max_tokens:
            res.add("token-budget", "error", f"Estimated {tokens} tokens exceeds --max-tokens {max_tokens}.")
        else:
            res.add("token-budget", "info", f"Estimated {tokens} tokens is within --max-tokens {max_tokens}.")
    if max_bytes is not None:
        if size > max_bytes:
            res.add("byte-budget", "error", f"File size {size} bytes exceeds --max-bytes {max_bytes}.")
        else:
            res.add("byte-budget", "info", f"File size {size} bytes is within --max-bytes {max_bytes}.")
    elif size > 512 * 1024:
        res.add("byte-budget", "warning", f"File size {size} bytes is unusually large for an llms.txt file.")


def parse_date(value: str) -> datetime | None:
    value = value.strip()
    try:
        if len(value) == 10:
            return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_sitemap_lastmods(xml_bytes: bytes) -> list[datetime]:
    import xml.etree.ElementTree as ET

    out: list[datetime] = []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return out
    for el in root.iter():
        if _local(el.tag) == "lastmod" and el.text:
            dt = parse_date(el.text)
            if dt:
                out.append(dt)
    return out


def sitemap_children(xml_bytes: bytes) -> list[str]:
    import xml.etree.ElementTree as ET

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return []
    if _local(root.tag) != "sitemapindex":
        return []
    kids = []
    for el in root:
        for c in el:
            if _local(c.tag) == "loc" and c.text:
                kids.append(c.text.strip())
    return kids
