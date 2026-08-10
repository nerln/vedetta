# -*- coding: utf-8 -*-
"""Twitter/X reads.

agent-reach reaches Twitter by installing ``twitter-cli`` and feeding it cookies
extracted from your browser. Both halves of that are avoidable: X still serves
single tweets to anonymous clients through the endpoint its own embed widget
uses, and the profile timeline through the syndication host behind it.

Where a credential *is* required, it comes from :mod:`vedetta.auth` — pasted in
by hand, bound to X's hosts, dropped on any redirect that leaves them, and
usable only for GET because no other verb exists in this codebase.

Tweet text is written by strangers and is fenced like everything else. Counts,
ids and timestamps are typed API fields and go to verified metadata.
"""

from __future__ import annotations

import json
import re

from .auth import get_credential
from .extract import decode_body
from .net import BlockedByProvider, FetchError, fetch
from .sanitize import new_nonce

SYNDICATION_CDN = "cdn.syndication.twimg.com"
SYNDICATION_HOST = "syndication.twitter.com"

_BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"
)
_TWEET_ID_RE = re.compile(r"^\d{1,25}$")
_HANDLE_RE = re.compile(r"^[A-Za-z0-9_]{1,15}$")
_STATUS_URL_RE = re.compile(r"(?:twitter|x)\.com/[^/]+/status(?:es)?/(\d{1,25})")
_NEXT_DATA_RE = re.compile(r'id="__NEXT_DATA__"[^>]*>(.*?)</script>', re.S)


def _tweet_id(value: str) -> str:
    """Accept a bare id or any status URL; refuse anything else."""
    raw = str(value or "").strip()
    if _TWEET_ID_RE.match(raw):
        return raw
    match = _STATUS_URL_RE.search(raw)
    if match:
        return match.group(1)
    raise FetchError("expected a tweet id or a twitter.com/x.com status URL")


def _handle(value: str) -> str:
    raw = str(value or "").strip().lstrip("@")
    if raw.startswith("http"):
        parts = [p for p in raw.split("/") if p]
        raw = parts[2] if len(parts) > 2 else ""
    if not _HANDLE_RE.match(raw):
        raise FetchError("expected an X handle (letters, digits, underscore, max 15)")
    return raw


def _syndication_json(host: str, path: str, *, timeout: float = 20.0):
    result = fetch(
        f"https://{host}{path}",
        allowed_hosts=[host],
        accept="application/json,text/html;q=0.9",
        timeout=timeout,
        max_bytes=8 * 1024 * 1024,
        headers={"User-Agent": _BROWSER_UA},
        credential=get_credential("twitter"),
    )
    if result.status in (401, 403):
        raise BlockedByProvider(
            f"{host} refused this request (HTTP {result.status}). "
            "Try: vedetta auth set twitter"
        )
    if result.status == 429:
        raise BlockedByProvider(
            f"{host} is rate-limiting (HTTP 429). This endpoint throttles hard "
            "for anonymous clients; wait a minute or configure a credential."
        )
    if result.status == 404:
        raise FetchError(f"{host} returned 404 — no such tweet, or it is protected/deleted")
    if result.status >= 400:
        raise FetchError(f"{host} returned HTTP {result.status}")

    body = decode_body(result.body, result.content_type).strip()
    if not body or body in ("{}", "[]"):
        raise FetchError("X returned an empty record — the tweet is protected, deleted, or age-gated")

    # The tweet endpoint answers JSON; the timeline answers a rendered page with
    # its data in a __NEXT_DATA__ script tag. Handle both rather than keeping two
    # near-identical fetch helpers.
    if body[0] not in "{[":
        embedded = _NEXT_DATA_RE.search(body)
        if not embedded:
            raise FetchError(
                f"{host} returned a page with no embedded data — the response shape changed"
            )
        body = embedded.group(1)

    try:
        return json.loads(body)
    except json.JSONDecodeError:
        raise FetchError(f"{host} returned a body that is not valid JSON") from None


def twitter_tweet(tweet):
    """Read one tweet anonymously, via the endpoint X's own embed widget uses."""
    from .sources import SourceResult, _pack

    tid = _tweet_id(tweet)
    nonce = new_nonce()
    # `token` is required but unvalidated; the widget generates a throwaway.
    data = _syndication_json(SYNDICATION_CDN, f"/tweet-result?id={tid}&lang=en&token=a")

    user = data.get("user") or {}
    facts = {
        "id": data.get("id_str"),
        "created_at": data.get("created_at"),
        "lang": data.get("lang"),
        "favorite_count": data.get("favorite_count"),
        "conversation_count": data.get("conversation_count"),
        "author_handle": user.get("screen_name"),
        "author_is_blue_verified": user.get("is_blue_verified"),
        "url": f"https://x.com/{user.get('screen_name', 'i')}/status/{tid}",
        "has_media": bool(data.get("mediaDetails") or data.get("photos") or data.get("video")),
        "is_quote": bool(data.get("quoted_tweet")),
    }

    items = []
    if data.get("text"):
        items.append(_pack(str(data["text"]), facts["url"], nonce, max_chars=8_000))
    # The display name is user-chosen text and belongs behind the fence too.
    if user.get("name"):
        items.append(_pack(f"author display name: {user['name']}", facts["url"], nonce, max_chars=500))
    quoted = data.get("quoted_tweet") or {}
    if quoted.get("text"):
        items.append(_pack(str(quoted["text"]), facts["url"] + " (quoted)", nonce, max_chars=8_000))

    return SourceResult(source="twitter.tweet", query=tid, items=items, meta=facts)


def twitter_profile(handle, *, limit: int = 20):
    """Recent tweets from one account, via the syndication timeline."""
    from .sources import SourceResult, _pack

    name = _handle(handle)
    nonce = new_nonce()
    data = _syndication_json(
        SYNDICATION_HOST, f"/srv/timeline-profile/screen-name/{name}", timeout=25.0
    )

    entries = _timeline_entries(data)
    if not entries:
        raise FetchError(
            f"no timeline entries for @{name} — the account may be protected, "
            "empty, or the syndication response shape changed"
        )

    items, rows = [], []
    for entry in entries[:limit]:
        tid = str(entry.get("id_str") or entry.get("rest_id") or "")
        url = f"https://x.com/{name}/status/{tid}" if tid else f"https://x.com/{name}"
        rows.append({
            "id": tid or None,
            "created_at": entry.get("created_at"),
            "favorite_count": entry.get("favorite_count"),
            "retweet_count": entry.get("retweet_count"),
            "url": url,
        })
        text = entry.get("full_text") or entry.get("text")
        if text:
            items.append(_pack(str(text), url, nonce, max_chars=8_000))

    return SourceResult(
        source="twitter.profile", query=name, items=items,
        meta={"handle": name, "returned": len(rows), "results": rows},
    )


def _timeline_entries(payload) -> list[dict]:
    """Pull tweet objects out of the syndication payload.

    The response is a Next.js page blob whose shape X changes without notice, so
    this walks for objects that look like tweets rather than hard-coding a path.
    A structural walk degrades to "found nothing" when the shape moves; a fixed
    path raises KeyError and looks like a bug in vedetta.
    """
    found: list[dict] = []
    seen: set[str] = set()
    stack = [payload]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            has_text = "full_text" in node or "text" in node
            tid = str(node.get("id_str") or node.get("rest_id") or "")
            if has_text and tid and tid not in seen:
                seen.add(tid)
                found.append(node)
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    found.sort(key=lambda t: str(t.get("created_at") or ""), reverse=True)
    return found
