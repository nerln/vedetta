# -*- coding: utf-8 -*-
"""Read-only sources.

Every source obeys the same three rules:

* It reaches only public, unauthenticated endpoints. No cookies, no browser
  profiles, no credential stores, no login flows. The whole category of
  "session hijacked via the agent" is removed by not having sessions.
* API-backed sources are locked to a fixed host. Only ``web`` accepts an
  arbitrary URL, and it goes through the same SSRF guard as everything else.
* Nothing returns raw text. Every return value is a :class:`Sanitized`, so the
  caller cannot accidentally splice fetched content into an instruction stream.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, quote_plus

from .extract import decode_body, html_to_text
from .net import DEFAULT_MAX_BYTES, BlockedByProvider, FetchError, FetchResult, fetch
from .sanitize import Sanitized, new_nonce, sanitize

GITHUB_API = "api.github.com"
HN_API = "hn.algolia.com"
REDDIT_HOST = "www.reddit.com"
PYPI_HOST = "pypi.org"
NPM_HOST = "registry.npmjs.org"
OPENALEX_HOST = "api.openalex.org"
CRATES_HOST = "crates.io"

# Reddit serves anonymous clients a block page unless the UA looks like a browser.
_BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"
)


@dataclass
class SourceResult:
    source: str
    query: str
    items: list[Sanitized]
    meta: dict[str, Any]


def _fetch_with_backoff(url: str, *, retries: int = 1, **kwargs) -> FetchResult:
    """Retry only on 429/503, and only briefly. Public APIs throttle; that is normal."""
    import time

    delay = 1.5
    last: FetchResult | None = None
    for attempt in range(retries + 1):
        last = fetch(url, **kwargs)
        if last.status not in (429, 503) or attempt == retries:
            return last
        time.sleep(delay)
        delay *= 2
    assert last is not None
    return last


def _json_fetch(host: str, path: str, *, timeout: float = 20.0, retries: int = 1,
                platform: str | None = None, headers: dict[str, str] | None = None) -> Any:
    """Fetch JSON from a fixed host. The host is never caller-controlled.

    *platform* names an optional credential (see :mod:`vedetta.auth`). When one
    is configured it is attached; when it is not, the request goes out
    anonymous and a refusal is reported as such.
    """
    from .auth import get_credential

    credential = get_credential(platform) if platform else None
    result = _fetch_with_backoff(
        f"https://{host}{path}",
        allowed_hosts=[host],
        timeout=timeout,
        accept="application/json",
        retries=retries,
        credential=credential,
        headers=headers,
    )
    if result.status in (401, 403):
        if credential is None and platform:
            raise BlockedByProvider(
                f"{host} refused an anonymous request (HTTP {result.status}). "
                f"Configure read-only access with: vedetta auth set {platform}"
            )
        if credential is not None:
            raise BlockedByProvider(
                f"{host} rejected the stored {platform} credential (HTTP {result.status}); "
                "it has probably expired. Re-set it with: vedetta auth set " + str(platform)
            )
        raise BlockedByProvider(
            f"{host} refused an unauthenticated request (HTTP {result.status})."
        )
    if result.status == 429:
        raise BlockedByProvider(f"{host} is rate-limiting (HTTP 429); try again later.")
    if result.status >= 400:
        raise FetchError(f"{host} returned HTTP {result.status}")
    try:
        return json.loads(decode_body(result.body, result.content_type))
    except json.JSONDecodeError:
        raise FetchError(f"{host} returned a body that is not valid JSON") from None


def _pack(text: str, url: str, nonce: str, *, max_chars: int = 40_000) -> Sanitized:
    return sanitize(text, url, max_chars=max_chars, nonce=nonce)


# --------------------------------------------------------------------------
# web
# --------------------------------------------------------------------------

def read_web(url: str, *, allowed_hosts=None, max_chars: int = 120_000,
             max_bytes: int = DEFAULT_MAX_BYTES) -> SourceResult:
    """Read one public web page as text. The only source taking a free URL."""
    result = fetch(url, allowed_hosts=allowed_hosts, max_bytes=max_bytes)
    raw = decode_body(result.body, result.content_type)

    if result.content_type in ("text/html", "application/xhtml+xml") or raw.lstrip()[:1] == "<":
        text, title, hidden = html_to_text(raw)
    else:
        text, title, hidden = raw, None, 0

    item = sanitize(text, result.final_url, max_chars=max_chars)
    if hidden:
        item.signals.append(f"hidden_html_blocks({hidden})")
    return SourceResult(
        source="web",
        query=url,
        items=[item],
        meta={
            "status": result.status,
            "content_type": result.content_type,
            "title": title,
            "final_url": result.final_url,
            "redirect_hops": result.hops,
            "hidden_blocks_dropped": hidden,
            "bytes": len(result.body),
        },
    )


# --------------------------------------------------------------------------
# github
# --------------------------------------------------------------------------

_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}$")


def github_repo(repo: str) -> SourceResult:
    """Metadata + README for ``owner/name``. Useful for vetting a dependency."""
    if not _REPO_RE.match(repo):
        raise FetchError("repo must look like owner/name")
    nonce = new_nonce()
    data = _json_fetch(GITHUB_API, f"/repos/{quote(repo)}", platform="github")

    facts = {
        "full_name": data.get("full_name"),
        "description": data.get("description"),
        "stars": data.get("stargazers_count"),
        "forks": data.get("forks_count"),
        "open_issues": data.get("open_issues_count"),
        "created_at": data.get("created_at"),
        "pushed_at": data.get("pushed_at"),
        "license": (data.get("license") or {}).get("spdx_id"),
        "archived": data.get("archived"),
        "default_branch": data.get("default_branch"),
        "homepage": data.get("homepage"),
    }

    items = []
    # description comes from the repo owner: untrusted, fence it like any text.
    if data.get("description"):
        items.append(_pack(str(data["description"]), f"https://github.com/{repo} (description)", nonce))
    try:
        readme = _json_fetch(GITHUB_API, f"/repos/{quote(repo)}/readme", platform="github")
        import base64
        if readme.get("encoding") == "base64":
            body = base64.b64decode(readme.get("content", "")).decode("utf-8", errors="replace")
            items.append(_pack(body, f"https://github.com/{repo} (README)", nonce, max_chars=60_000))
    except FetchError:
        facts["readme"] = "unavailable"

    return SourceResult(source="github.repo", query=repo, items=items, meta=facts)


def github_search(query: str, *, limit: int = 10) -> SourceResult:
    nonce = new_nonce()
    data = _json_fetch(
        GITHUB_API,
        f"/search/repositories?q={quote_plus(query)}&sort=stars&order=desc&per_page={min(limit, 50)}",
        platform="github",
    )
    rows = []
    items = []
    for repo in (data.get("items") or [])[:limit]:
        rows.append({
            "full_name": repo.get("full_name"),
            "stars": repo.get("stargazers_count"),
            "pushed_at": repo.get("pushed_at"),
            "license": (repo.get("license") or {}).get("spdx_id"),
            "url": repo.get("html_url"),
        })
        if repo.get("description"):
            items.append(_pack(
                f"{repo.get('full_name')}: {repo['description']}",
                repo.get("html_url") or "https://github.com",
                nonce, max_chars=2_000,
            ))
    return SourceResult(
        source="github.search", query=query, items=items,
        meta={"total": data.get("total_count"), "results": rows},
    )


# --------------------------------------------------------------------------
# package registries — supply-chain vetting
# --------------------------------------------------------------------------

def pypi_package(name: str) -> SourceResult:
    if not re.match(r"^[A-Za-z0-9._-]{1,120}$", name):
        raise FetchError("invalid PyPI package name")
    nonce = new_nonce()
    data = _json_fetch(PYPI_HOST, f"/pypi/{quote(name)}/json")
    info = data.get("info") or {}
    releases = data.get("releases") or {}
    facts = {
        "name": info.get("name"),
        "version": info.get("version"),
        "license": info.get("license"),
        "home_page": info.get("home_page"),
        "project_urls": info.get("project_urls"),
        "requires_dist": info.get("requires_dist"),
        "requires_python": info.get("requires_python"),
        "yanked": any(
            f.get("yanked") for files in releases.values() for f in files
        ),
        "release_count": len(releases),
    }
    items = []
    if info.get("summary"):
        items.append(_pack(str(info["summary"]), f"https://pypi.org/project/{name}/", nonce, max_chars=4_000))
    return SourceResult(source="pypi", query=name, items=items, meta=facts)


def npm_package(name: str) -> SourceResult:
    if not re.match(r"^(@[A-Za-z0-9._-]{1,60}/)?[A-Za-z0-9._-]{1,120}$", name):
        raise FetchError("invalid npm package name")
    nonce = new_nonce()
    data = _json_fetch(NPM_HOST, f"/{quote(name, safe='@/')}")
    latest_tag = (data.get("dist-tags") or {}).get("latest")
    latest = (data.get("versions") or {}).get(latest_tag) or {}
    facts = {
        "name": data.get("name"),
        "latest": latest_tag,
        "license": data.get("license") or latest.get("license"),
        "maintainers": [m.get("name") for m in (data.get("maintainers") or [])],
        "dependencies": sorted((latest.get("dependencies") or {}).keys()),
        "has_install_scripts": bool(
            set(latest.get("scripts", {}) or {}) & {"preinstall", "install", "postinstall"}
        ),
        "version_count": len(data.get("versions") or {}),
        "last_publish": (data.get("time") or {}).get(latest_tag),
    }
    items = []
    if data.get("description"):
        items.append(_pack(str(data["description"]), f"https://www.npmjs.com/package/{name}", nonce, max_chars=4_000))
    return SourceResult(source="npm", query=name, items=items, meta=facts)


def crates_package(name: str) -> SourceResult:
    if not re.match(r"^[A-Za-z0-9_-]{1,64}$", name):
        raise FetchError("invalid crate name")
    nonce = new_nonce()
    data = _json_fetch(CRATES_HOST, f"/api/v1/crates/{quote(name)}")
    crate = data.get("crate") or {}
    versions = data.get("versions") or []
    newest = versions[0] if versions else {}
    facts = {
        "name": crate.get("name"),
        "newest_version": crate.get("newest_version"),
        "downloads": crate.get("downloads"),
        "recent_downloads": crate.get("recent_downloads"),
        "license": newest.get("license"),
        "repository": crate.get("repository"),
        "homepage": crate.get("homepage"),
        "created_at": crate.get("created_at"),
        "updated_at": crate.get("updated_at"),
        "version_count": len(versions),
        "yanked_versions": sum(1 for v in versions if v.get("yanked")),
    }
    items = []
    if crate.get("description"):
        items.append(_pack(str(crate["description"]),
                           f"https://crates.io/crates/{name}", nonce, max_chars=4_000))
    return SourceResult(source="crates", query=name, items=items, meta=facts)


# --------------------------------------------------------------------------
# discussion
# --------------------------------------------------------------------------

def hn_search(query: str, *, limit: int = 15) -> SourceResult:
    nonce = new_nonce()
    data = _json_fetch(HN_API, f"/api/v1/search?query={quote_plus(query)}&hitsPerPage={min(limit, 50)}")
    items, rows = [], []
    for hit in (data.get("hits") or [])[:limit]:
        url = f"https://news.ycombinator.com/item?id={hit.get('objectID')}"
        rows.append({
            "title": hit.get("title") or hit.get("story_title"),
            "points": hit.get("points"),
            "num_comments": hit.get("num_comments"),
            "created_at": hit.get("created_at"),
            "url": url,
            "link": hit.get("url"),
        })
        text = "\n".join(
            filter(None, [hit.get("title"), hit.get("story_title"), hit.get("comment_text"), hit.get("story_text")])
        )
        if text:
            items.append(_pack(text, url, nonce, max_chars=8_000))
    return SourceResult(source="hackernews", query=query, items=items,
                        meta={"total": data.get("nbHits"), "results": rows})


def reddit_search(query: str, *, limit: int = 15, subreddit: str | None = None) -> SourceResult:
    nonce = new_nonce()
    if subreddit and not re.match(r"^[A-Za-z0-9_]{1,40}$", subreddit):
        raise FetchError("invalid subreddit name")
    path = f"/r/{subreddit}/search.json" if subreddit else "/search.json"
    path += f"?q={quote_plus(query)}&limit={min(limit, 50)}&sort=relevance"
    if subreddit:
        path += "&restrict_sr=1"
    data = _json_fetch(
        REDDIT_HOST, path, platform="reddit",
        headers={"User-Agent": _BROWSER_UA},
    )

    items, rows = [], []
    for child in ((data.get("data") or {}).get("children") or [])[:limit]:
        post = child.get("data") or {}
        url = "https://www.reddit.com" + str(post.get("permalink") or "")
        rows.append({
            "title_is_untrusted": True,
            "subreddit": post.get("subreddit"),
            "score": post.get("score"),
            "num_comments": post.get("num_comments"),
            "created_utc": post.get("created_utc"),
            "url": url,
        })
        text = "\n".join(filter(None, [post.get("title"), post.get("selftext")]))
        if text:
            items.append(_pack(text, url, nonce, max_chars=8_000))
    return SourceResult(source="reddit", query=query, items=items,
                        meta={"subreddit": subreddit, "results": rows})


def papers_search(query: str, *, limit: int = 10) -> SourceResult:
    """Scholarly search via OpenAlex.

    OpenAlex rather than the arXiv Atom API: it is open, needs no key, indexes
    arXiv preprints alongside published work, and — unlike ``export.arxiv.org``,
    which is unreachable from some networks — it answers reliably. Citation
    counts and venue come back as *verified metadata*; titles and abstracts are
    author-written text and get fenced like any other untrusted prose.
    """
    nonce = new_nonce()
    data = _json_fetch(
        OPENALEX_HOST,
        f"/works?search={quote_plus(query)}&per-page={min(limit, 50)}",
        timeout=30.0,
        retries=2,
    )
    items, rows = [], []
    for work in (data.get("results") or [])[:limit]:
        url = work.get("doi") or work.get("id") or "https://openalex.org"
        primary = work.get("primary_location") or {}
        source = primary.get("source") or {}
        rows.append({
            "title": work.get("display_name"),
            "year": work.get("publication_year"),
            "cited_by_count": work.get("cited_by_count"),
            "venue": source.get("display_name"),
            "open_access": (work.get("open_access") or {}).get("is_oa"),
            "url": url,
            "pdf": primary.get("pdf_url"),
        })
        text = "\n".join(filter(None, [
            work.get("display_name"),
            _inverted_index_to_text(work.get("abstract_inverted_index")),
        ]))
        if text:
            items.append(_pack(text, str(url), nonce, max_chars=8_000))
    return SourceResult(
        source="openalex", query=query, items=items,
        meta={"total": (data.get("meta") or {}).get("count"), "results": rows},
    )


def _inverted_index_to_text(index: dict | None) -> str:
    """OpenAlex ships abstracts as {word: [positions]}; rebuild the prose."""
    if not isinstance(index, dict):
        return ""
    positioned: list[tuple[int, str]] = []
    for word, positions in index.items():
        if isinstance(positions, list):
            positioned.extend((p, str(word)) for p in positions if isinstance(p, int))
    if not positioned:
        return ""
    positioned.sort()
    return " ".join(word for _, word in positioned[:2000])


# --------------------------------------------------------------------------
# feeds
# --------------------------------------------------------------------------

_DOCTYPE_RE = re.compile(r"<!DOCTYPE[^>]*\[", re.I)
_ENTITY_RE = re.compile(r"<!ENTITY", re.I)


def _parse_atom(xml_text: str) -> list[dict]:
    """Parse Atom/RSS with entity declarations refused outright.

    ``xml.etree`` does not resolve external entities, but it will happily expand
    an internal entity bomb. Rather than depend on ``defusedxml``, refuse any
    document that declares entities at all — no legitimate feed needs them.
    """
    if _DOCTYPE_RE.search(xml_text) or _ENTITY_RE.search(xml_text):
        raise FetchError("XML declares entities; refused (entity-expansion guard)")

    import xml.etree.ElementTree as ET

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise FetchError(f"malformed XML: {exc}") from None

    def strip_ns(tag: str) -> str:
        return tag.rsplit("}", 1)[-1].lower()

    entries: list[dict] = []
    for node in root.iter():
        if strip_ns(node.tag) not in ("entry", "item"):
            continue
        row: dict[str, str] = {}
        for child in node:
            key = strip_ns(child.tag)
            if key == "link" and not (child.text or "").strip():
                row.setdefault("id", child.attrib.get("href", ""))
            elif key in ("title", "summary", "description", "published", "updated", "pubdate", "id", "link"):
                value = "".join(child.itertext()).strip()
                if value:
                    row.setdefault("id" if key == "link" else key, value)
        if row:
            entries.append(row)
    return entries


def read_feed(url: str, *, limit: int = 20, allowed_hosts=None) -> SourceResult:
    nonce = new_nonce()
    result = fetch(url, allowed_hosts=allowed_hosts,
                   accept="application/atom+xml,application/rss+xml,application/xml,text/xml")
    entries = _parse_atom(decode_body(result.body, result.content_type))
    items, rows = [], []
    for entry in entries[:limit]:
        link = entry.get("id") or result.final_url
        rows.append({"published": entry.get("published") or entry.get("pubdate") or entry.get("updated"),
                     "url": link})
        text = "\n".join(filter(None, [entry.get("title"), entry.get("summary") or entry.get("description")]))
        if text:
            items.append(_pack(text, link, nonce, max_chars=8_000))
    return SourceResult(source="feed", query=url, items=items,
                        meta={"final_url": result.final_url, "entry_count": len(entries), "results": rows})
