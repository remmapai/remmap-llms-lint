"""HTTP fetching with redirect-aware SSRF checks (standard library only)."""

from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlparse

from . import __version__
from .ssrf import SSRFError, validate_url

USER_AGENT = f"remmap-llms-lint/{__version__} (+https://remmap.com/tools)"
MAX_BYTES = 5 * 1024 * 1024
MAX_REDIRECTS = 5


class FetchError(Exception):
    """Raised when a document cannot be fetched."""


@dataclass
class FetchResult:
    url: str
    final_url: str
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    redirects: list[str] = field(default_factory=list)

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())

    @property
    def last_modified(self):
        value = self.header("last-modified")
        if not value:
            return None
        try:
            return parsedate_to_datetime(value)
        except (TypeError, ValueError, IndexError):
            return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def fetch(
    url: str,
    *,
    method: str = "GET",
    timeout: float = 10.0,
    allow_private: bool = False,
    max_bytes: int = MAX_BYTES,
) -> FetchResult:
    """Fetch a URL, validating every redirect hop against SSRF rules.

    Returns the final response for any HTTP status (including 4xx/5xx) so callers
    can decide how to report it. Raises FetchError on network errors and SSRFError
    when a hop resolves to a blocked address.
    """
    current = url
    redirects: list[str] = []
    for _ in range(MAX_REDIRECTS + 1):
        validate_url(current, allow_private=allow_private)
        req = urllib.request.Request(
            current,
            method=method,
            headers={"User-Agent": USER_AGENT, "Accept": "text/plain, text/markdown, */*;q=0.5"},
        )
        try:
            resp = _OPENER.open(req, timeout=timeout)
            status = resp.status
            headers = resp.headers
            body = resp.read(max_bytes + 1) if method != "HEAD" else b""
            resp.close()
        except urllib.error.HTTPError as exc:
            status = exc.code
            headers = exc.headers
            if status in (301, 302, 303, 307, 308):
                location = headers.get("Location") if headers else None
                exc.close()
                if not location:
                    raise FetchError(f"HTTP {status} redirect from {current} without a Location header.")
                redirects.append(current)
                current = urljoin(current, location)
                if urlparse(current).scheme not in ("http", "https"):
                    raise SSRFError(f"Redirect to unsupported scheme in '{current}'.")
                continue
            try:
                body = exc.read(max_bytes + 1) if method != "HEAD" else b""
            except Exception:
                body = b""
            exc.close()
        except SSRFError:
            raise
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            reason = getattr(exc, "reason", exc)
            raise FetchError(f"Could not fetch {current}: {reason}") from exc

        if len(body) > max_bytes:
            raise FetchError(f"{current} exceeds the {max_bytes} byte download limit.")
        hdrs = {k.lower(): v for k, v in (headers.items() if headers else [])}
        return FetchResult(url=url, final_url=current, status=status, headers=hdrs, body=body, redirects=redirects)
    raise FetchError(f"Too many redirects (>{MAX_REDIRECTS}) starting from {url}.")


def check_link(url: str, *, timeout: float = 10.0, allow_private: bool = False) -> tuple[int | None, str]:
    """Check that a linked URL is live. Uses HEAD and falls back to GET.

    Returns (status, detail). status is None when the request failed.
    """
    try:
        res = fetch(url, method="HEAD", timeout=timeout, allow_private=allow_private)
        if res.status in (400, 403, 405, 406, 429, 500, 501) or res.status == 404:
            # Some servers reject HEAD or answer differently; confirm with GET.
            res = fetch(url, method="GET", timeout=timeout, allow_private=allow_private, max_bytes=64 * 1024)
        return res.status, f"HTTP {res.status}"
    except SSRFError as exc:
        return None, f"blocked by SSRF protection: {exc}"
    except FetchError as exc:
        return None, str(exc)
