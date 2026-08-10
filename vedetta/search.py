# -*- coding: utf-8 -*-
"""Web search without an API key.

agent-reach routes search through Exa, which needs an account and a key. That
is a fine tradeoff, but it means the search path stops working the moment a key
expires, and it puts a third party between the user and every query they run.

Here search is scraped from engines that answer anonymously, with a fallback
chain: if the first engine blocks or changes its markup, the next one answers.
Result titles and snippets are engine-rendered summaries of pages written by
strangers — fully untrusted — so they are fenced like everything else. Result
*URLs* are validated with the same guard as any other fetch target before being
handed back, because a search result is exactly the sort of attacker-influenced
value that would otherwise walk a naive caller straight into an internal host.
"""

from __future__ import annotations

import html as html_module
import re
from urllib.parse import parse_qs, quote_plus, unquote, urlsplit

from .net import BlockedByProvider, FetchError, fetch, validate_url
from .sanitize import new_nonce

DDG_HOST = "lite.duckduckgo.com"
MOJEEK_HOST = "www.mojeek.com"

# Search engines fingerprint on User-Agent and serve anonymous clients a
# challenge page otherwise. This is the ordinary desktop string, not an attempt
# to defeat a bot check that has actually fired: when an engine says no, the
# chain moves to the next engine rather than trying harder.
_BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"
)

_DDG_RESULT = re.compile(
    r"<a[^>]+href=[\"']([^\"']+)[\"'][^>]*class=[\"']result-link[\"'][^>]*>(.*?)</a>",
    re.S | re.I,
)
_DDG_SNIPPET = re.compile(
    r"<td[^>]*class=[\"']result-snippet[\"'][^>]*>(.*?)</td>", re.S | re.I
)
_MOJEEK_RESULT = re.compile(
    r"<a[^>]+class=[\"']ob[\"'][^>]*href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.S | re.I
)
_MOJEEK_ALT = re.compile(
    r"<h2><a[^>]+href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a></h2>(?:.*?<p[^>]*class=[\"']s[\"'][^>]*>(.*?)</p>)?",
    re.S | re.I,
)
_TAGS = re.compile(r"<[^>]+>")


def _plain(fragment: str) -> str:
    return html_module.unescape(_TAGS.sub("", fragment or "")).strip()


def _unwrap_redirect(href: str) -> str | None:
    """DuckDuckGo wraps every result in /l/?uddg=<encoded>. Unwrap it.

    Returning the wrapper would hand the caller a URL whose real destination is
    hidden inside a query parameter, which is precisely the shape a link-safety
    check is supposed to be able to read.
    """
    href = html_module.unescape(href or "").strip()
    if href.startswith("//"):
        href = "https:" + href
    try:
        parts = urlsplit(href)
    except ValueError:
        return None
    if parts.path.startswith("/l/") or "uddg=" in (parts.query or ""):
        target = parse_qs(parts.query).get("uddg", [None])[0]
        if not target:
            return None
        href = unquote(target)
    return href or None


def _safe_result_url(href: str) -> tuple[str | None, str | None]:
    """Return ``(url, refusal_reason)``. A refused URL is reported, not hidden."""
    target = _unwrap_redirect(href)
    if not target:
        return None, "unparseable result URL"
    try:
        normalized, _, _, _ = validate_url(target)
    except FetchError as exc:
        return None, str(exc)
    return normalized, None


def _search_ddg(query: str, limit: int) -> list[dict]:
    result = fetch(
        f"https://{DDG_HOST}/lite/?q={quote_plus(query)}",
        allowed_hosts=[DDG_HOST],
        accept="text/html",
        headers={"User-Agent": _BROWSER_UA},
    )
    if result.status in (401, 403, 429):
        raise BlockedByProvider(f"DuckDuckGo returned HTTP {result.status}")
    if result.status >= 400:
        raise FetchError(f"DuckDuckGo returned HTTP {result.status}")

    body = result.body.decode("utf-8", errors="replace")
    links = _DDG_RESULT.findall(body)
    snippets = [_plain(s) for s in _DDG_SNIPPET.findall(body)]

    rows: list[dict] = []
    for index, (href, title) in enumerate(links[:limit]):
        url, refusal = _safe_result_url(href)
        rows.append({
            "rank": index + 1,
            "title": _plain(title),
            "url": url,
            "snippet": snippets[index] if index < len(snippets) else "",
            "refused": refusal,
            "engine": "duckduckgo",
        })
    return rows


def _search_mojeek(query: str, limit: int) -> list[dict]:
    result = fetch(
        f"https://{MOJEEK_HOST}/search?q={quote_plus(query)}",
        allowed_hosts=[MOJEEK_HOST],
        accept="text/html",
        headers={"User-Agent": _BROWSER_UA},
    )
    if result.status in (401, 403, 429):
        raise BlockedByProvider(f"Mojeek returned HTTP {result.status}")
    if result.status >= 400:
        raise FetchError(f"Mojeek returned HTTP {result.status}")

    body = result.body.decode("utf-8", errors="replace")
    matches = _MOJEEK_ALT.findall(body) or [
        (href, title, "") for href, title in _MOJEEK_RESULT.findall(body)
    ]

    rows: list[dict] = []
    for index, match in enumerate(matches[:limit]):
        href, title = match[0], match[1]
        snippet = match[2] if len(match) > 2 else ""
        url, refusal = _safe_result_url(href)
        rows.append({
            "rank": index + 1,
            "title": _plain(title),
            "url": url,
            "snippet": _plain(snippet),
            "refused": refusal,
            "engine": "mojeek",
        })
    return rows


ENGINES = (("duckduckgo", _search_ddg), ("mojeek", _search_mojeek))


def web_search(query: str, *, limit: int = 10, engine: str | None = None):
    """Search the public web, falling through the engine chain on refusal."""
    from .sources import SourceResult, _pack

    if not str(query or "").strip():
        raise FetchError("empty search query")

    chain = [e for e in ENGINES if engine is None or e[0] == engine]
    if not chain:
        raise FetchError(f"unknown engine {engine!r}; known: {[e[0] for e in ENGINES]}")

    nonce = new_nonce()
    attempts: list[str] = []
    rows: list[dict] = []
    used = None

    for name, backend in chain:
        try:
            rows = backend(query, limit)
        except (BlockedByProvider, FetchError) as exc:
            attempts.append(f"{name}: {exc}")
            continue
        if rows:
            used = name
            break
        attempts.append(f"{name}: answered but yielded no parseable results")

    if not rows:
        raise BlockedByProvider(
            "no search engine answered with parseable results — " + "; ".join(attempts)
        )

    items = []
    for row in rows:
        text = "\n".join(filter(None, [row["title"], row["snippet"]]))
        if text:
            items.append(_pack(text, row["url"] or "(refused URL)", nonce, max_chars=4_000))

    return SourceResult(
        source=f"search.{used}",
        query=query,
        items=items,
        meta={
            "engine": used,
            "engines_tried": attempts or None,
            "result_count": len(rows),
            "results": [
                {k: v for k, v in row.items() if k != "snippet"} for row in rows
            ],
        },
    )
