# -*- coding: utf-8 -*-
"""Discussion boards, where the payload is always someone else's prose.

These four sources exist because vetting a library or a claim usually means
reading what strangers said about it, and that is precisely the text an agent
must never obey. So the split is enforced harder here than anywhere else:
scores, counts, dates and links come back as verified metadata, while every
word a human typed — title, post body, comment — goes through :func:`_pack`
and lands in ``items``.

Two provider quirks are handled rather than papered over:

* V2EX kept its read-only v1 endpoints alive but has no public search. Search
  is a refusal with a reason, not a lookalike built from the hot list.
* Stack Exchange reports throttling as HTTP 400 with an error name in the
  envelope, not as 429, so it needs its own status mapping to end up reported
  as BLOCKED instead of broken. Its responses are always gzip-encoded; net.py
  decompresses before anything here sees them.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import quote_plus

from .extract import decode_body, html_to_text
from .net import BlockedByProvider, FetchError
from .sanitize import new_nonce
from .sources import SourceResult, _fetch_with_backoff, _json_fetch, _pack

V2EX_HOST = "www.v2ex.com"
LOBSTERS_HOST = "lobste.rs"
STACKEXCHANGE_HOST = "api.stackexchange.com"
HN_ALGOLIA_HOST = "hn.algolia.com"

# lobste.rs tags are a controlled vocabulary; "c++" and comma-joined lists such
# as "security,python" are both legal, so the character class is wider than a
# plain slug and every accepted value is still percent-encoded before use.
_LOBSTERS_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9+._,-]{0,60}$")
_SE_SITE_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,60}$")
_HN_ID_RE = re.compile(r"^[0-9]{1,12}$")
_SE_ERROR_NAME_RE = re.compile(r"^[a-z_]{1,40}$")


# --------------------------------------------------------------------------
# v2ex
# --------------------------------------------------------------------------

def v2ex_hot(*, limit: int = 20) -> SourceResult:
    """The V2EX hot list through the frozen-but-live v1 API.

    V2EX stopped documenting v1 and never switched it off; v2 answers
    ``401 Token not found`` to anyone without a personal access token, which
    vedetta will not hold. Hot and latest are therefore the whole public
    surface, and this is the more useful half.
    """
    nonce = new_nonce()
    data = _json_fetch(V2EX_HOST, "/api/topics/hot.json")
    if not isinstance(data, list):
        raise FetchError(f"{V2EX_HOST} returned an unexpected shape for the hot list")

    items: list[Any] = []
    rows: list[dict[str, Any]] = []
    for topic in data[:limit]:
        if not isinstance(topic, dict):
            continue
        url = topic.get("url") or f"https://{V2EX_HOST}/t/{topic.get('id')}"
        rows.append({
            "title": topic.get("title"),
            "node": (topic.get("node") or {}).get("name"),
            "replies": topic.get("replies"),
            "created": topic.get("created"),
            "last_touched": topic.get("last_touched"),
            "url": url,
        })
        # `content` is what the author typed; `content_rendered` is the same
        # text wrapped in markup, so the raw field is the one worth fencing.
        text = "\n".join(filter(None, [topic.get("title"), topic.get("content")]))
        if text:
            items.append(_pack(text, str(url), nonce, max_chars=8_000))

    return SourceResult(
        source="v2ex.hot", query="hot", items=items,
        meta={"endpoint": "/api/topics/hot.json", "topic_count": len(data), "results": rows},
    )


def v2ex_search(query: str, *, limit: int = 15) -> SourceResult:
    """Always refuses: V2EX has no unauthenticated search.

    Measured, not assumed: ``/api/search``, ``/api/topics/search.json`` and
    every v1 spelling answer 404; ``/api/v2/*`` answers 401 ``Token not
    found``; and the site's own search box hands off to ``sov2ex.com``, a third
    party this function would have to un-pin its host to reach. Filtering the
    hot list client-side would answer to the name "search" while missing
    everything older than today, which is worse than saying no.
    """
    raise BlockedByProvider(
        f"{V2EX_HOST} exposes no public search endpoint: v1 search paths return 404, the v2 "
        "API requires a personal access token (HTTP 401), and the website delegates search to "
        "a third-party host. Use v2ex_hot() for the current front page."
    )


# --------------------------------------------------------------------------
# lobsters
# --------------------------------------------------------------------------

def lobsters(tag: str | None = None, *, limit: int = 25) -> SourceResult:
    """Front page, or one tag, from lobste.rs.

    Lobsters publishes a JSON twin of every index page, so no HTML scraping is
    needed. ``description_plain`` is preferred over ``description`` because the
    site already did the markup stripping; the HTML field is only a fallback.
    """
    nonce = new_nonce()
    if tag is None:
        path = "/hottest.json"
    else:
        if not _LOBSTERS_TAG_RE.match(tag):
            raise FetchError("invalid lobste.rs tag; expected something like 'security' or 'c++'")
        path = f"/t/{quote_plus(tag)}.json"

    data = _json_fetch(LOBSTERS_HOST, path)
    if not isinstance(data, list):
        raise FetchError(f"{LOBSTERS_HOST} returned an unexpected shape for {path}")

    items: list[Any] = []
    rows: list[dict[str, Any]] = []
    for story in data[:limit]:
        if not isinstance(story, dict):
            continue
        url = story.get("comments_url") or story.get("short_id_url") or f"https://{LOBSTERS_HOST}/"
        rows.append({
            "title": story.get("title"),
            "score": story.get("score"),
            "comment_count": story.get("comment_count"),
            "created_at": story.get("created_at"),
            "tags": story.get("tags"),
            "url": url,
            "link": story.get("url") or None,
        })
        body = story.get("description_plain")
        if not body and story.get("description"):
            body = html_to_text(str(story["description"]))[0]
        text = "\n".join(filter(None, [story.get("title"), body]))
        if text:
            items.append(_pack(text, str(url), nonce, max_chars=8_000))

    return SourceResult(
        source="lobsters", query=tag or "hottest", items=items,
        meta={"tag": tag, "endpoint": path, "story_count": len(data), "results": rows},
    )


# --------------------------------------------------------------------------
# stack exchange
# --------------------------------------------------------------------------

def _stackexchange_json(path: str) -> dict[str, Any]:
    """Fetch from the Stack Exchange API, mapping its odd error envelope.

    The API signals both throttling and key requirements with HTTP 400 and an
    ``error_name`` in the body, so routing through ``_json_fetch`` — which only
    inspects the status line — would report "come back later" as a defect.
    Only ``error_name`` is read out of the envelope, and only if it looks like
    the documented enum: ``error_message`` echoes caller input back, and
    provider text does not belong in an exception an agent will read.
    """
    result = _fetch_with_backoff(
        f"https://{STACKEXCHANGE_HOST}{path}",
        allowed_hosts=[STACKEXCHANGE_HOST],
        accept="application/json",
        timeout=25.0,
        retries=1,
    )
    body = decode_body(result.body, result.content_type)
    try:
        envelope = json.loads(body)
    except json.JSONDecodeError:
        envelope = None

    if result.status >= 400:
        name = ""
        if isinstance(envelope, dict):
            candidate = str(envelope.get("error_name") or "")
            name = candidate if _SE_ERROR_NAME_RE.match(candidate) else ""
        refused = {"throttle_violation", "access_denied", "key_required", "access_token_required"}
        if result.status in (401, 403, 429) or name in refused:
            raise BlockedByProvider(
                f"{STACKEXCHANGE_HOST} refused an unauthenticated request "
                f"(HTTP {result.status}{', ' + name if name else ''}). vedetta holds no API key "
                "by design, so there is no fallback."
            )
        raise FetchError(
            f"{STACKEXCHANGE_HOST} returned HTTP {result.status}"
            + (f" ({name})" if name else "")
        )

    if not isinstance(envelope, dict):
        raise FetchError(f"{STACKEXCHANGE_HOST} returned a body that is not a JSON object")
    return envelope


def stackexchange_search(query: str, *, site: str = "stackoverflow", limit: int = 15,
                         answers: int = 2) -> SourceResult:
    """Search one Stack Exchange site, highest-voted first.

    ``answers`` top answers per question are fetched in a single extra call —
    the API takes a semicolon-joined id list — because a question without its
    accepted answer is rarely what the caller wanted. Answer bodies arrive as
    HTML and are flattened before fencing. Pass ``answers=0`` to skip that
    second request and halve the quota cost.
    """
    if not _SE_SITE_RE.match(site):
        raise FetchError("invalid Stack Exchange site key; expected e.g. 'stackoverflow'")
    nonce = new_nonce()
    page_size = max(1, min(limit, 50))
    data = _stackexchange_json(
        f"/2.3/search/advanced?order=desc&sort=votes&q={quote_plus(query)}"
        f"&site={quote_plus(site)}&pagesize={page_size}"
    )

    questions = [q for q in (data.get("items") or []) if isinstance(q, dict)][:limit]
    items: list[Any] = []
    rows: list[dict[str, Any]] = []
    links: dict[int, str] = {}
    for question in questions:
        qid = question.get("question_id")
        link = str(question.get("link") or f"https://{site}.com")
        if isinstance(qid, int):
            links[qid] = link
        title = html_to_text(str(question.get("title") or ""))[0]
        rows.append({
            "title": title,
            "question_id": qid,
            "score": question.get("score"),
            "answer_count": question.get("answer_count"),
            "is_answered": question.get("is_answered"),
            "has_accepted_answer": question.get("accepted_answer_id") is not None,
            "view_count": question.get("view_count"),
            "creation_date": question.get("creation_date"),
            "last_activity_date": question.get("last_activity_date"),
            "tags": question.get("tags"),
            "link": link,
        })
        if title:
            items.append(_pack(title, link, nonce, max_chars=2_000))

    answers_fetched = 0
    if answers > 0 and links:
        answers_fetched = _append_answers(links, site, answers, nonce, items, rows)

    return SourceResult(
        source="stackexchange", query=query, items=items,
        meta={
            "site": site,
            "has_more": data.get("has_more"),
            "quota_remaining": data.get("quota_remaining"),
            "quota_max": data.get("quota_max"),
            "answers_returned": answers_fetched,
            "results": rows,
        },
    )


def _append_answers(links: dict[int, str], site: str, per_question: int, nonce: str,
                    items: list[Any], rows: list[dict[str, Any]]) -> int:
    """Fetch top answers for the questions found, and fence their bodies.

    A failure here degrades to "questions without answers" rather than losing
    the search: the second call spends the same daily quota as the first and is
    the likelier one to be throttled.
    """
    ids = ";".join(str(qid) for qid in sorted(links))
    page_size = max(1, min(len(links) * per_question, 100))
    try:
        data = _stackexchange_json(
            f"/2.3/questions/{ids}/answers?order=desc&sort=votes"
            f"&site={quote_plus(site)}&filter=withbody&pagesize={page_size}"
        )
    except FetchError:
        return 0

    seen: dict[int, int] = {}
    count = 0
    for answer in (data.get("items") or []):
        if not isinstance(answer, dict):
            continue
        qid = answer.get("question_id")
        if not isinstance(qid, int) or qid not in links:
            continue
        if seen.get(qid, 0) >= per_question:
            continue
        seen[qid] = seen.get(qid, 0) + 1
        url = f"{links[qid]}#{answer.get('answer_id')}"
        rows.append({
            "answer_id": answer.get("answer_id"),
            "question_id": qid,
            "score": answer.get("score"),
            "is_accepted": answer.get("is_accepted"),
            "creation_date": answer.get("creation_date"),
            "content_license": answer.get("content_license"),
            "link": url,
        })
        text = html_to_text(str(answer.get("body") or ""))[0]
        if text:
            items.append(_pack(text, url, nonce, max_chars=12_000))
            count += 1
    return count


# --------------------------------------------------------------------------
# hacker news — one thread
# --------------------------------------------------------------------------

def hn_item(item_id: int | str, *, max_comments: int = 50) -> SourceResult:
    """One Hacker News story with its comment tree, flattened in reading order.

    Algolia returns the whole thread nested in a single response, which is why
    this uses it rather than the Firebase API's one-request-per-comment. The
    tree is walked depth-first with an explicit stack — a popular thread nests
    deeper than the interpreter's recursion limit is worth risking — and cut
    off at ``max_comments`` so a 900-comment flamewar cannot blow the context
    window of whoever asked.
    """
    ident = str(item_id).strip()
    if not _HN_ID_RE.match(ident):
        raise FetchError("HN item id must be digits")
    nonce = new_nonce()
    data = _json_fetch(HN_ALGOLIA_HOST, f"/api/v1/items/{ident}")
    if not isinstance(data, dict):
        raise FetchError(f"{HN_ALGOLIA_HOST} returned an unexpected shape for item {ident}")

    def hn_url(node_id: Any) -> str:
        return f"https://news.ycombinator.com/item?id={node_id}"

    root_url = hn_url(data.get("id") or ident)
    items: list[Any] = []
    story_text = "\n".join(filter(None, [
        data.get("title"),
        html_to_text(str(data.get("text") or ""))[0] or None,
    ]))
    if story_text:
        items.append(_pack(story_text, root_url, nonce, max_chars=16_000))

    rows: list[dict[str, Any]] = []
    total = 0
    stack: list[tuple[dict, int]] = [
        (child, 1) for child in reversed(data.get("children") or []) if isinstance(child, dict)
    ]
    while stack:
        node, depth = stack.pop()
        total += 1
        for child in reversed(node.get("children") or []):
            if isinstance(child, dict):
                stack.append((child, depth + 1))
        if len(rows) >= max_comments:
            continue
        text = html_to_text(str(node.get("text") or ""))[0]
        if not text:
            continue
        url = hn_url(node.get("id"))
        rows.append({
            "id": node.get("id"),
            "depth": depth,
            "points": node.get("points"),
            "created_at": node.get("created_at"),
            "url": url,
        })
        items.append(_pack(text, url, nonce, max_chars=4_000))

    return SourceResult(
        source="hackernews.item", query=ident, items=items,
        meta={
            "title": data.get("title"),
            "type": data.get("type"),
            "points": data.get("points"),
            "created_at": data.get("created_at"),
            "url": root_url,
            "link": data.get("url"),
            "comments_total": total,
            "comments_returned": len(rows),
            "comments": rows,
        },
    )
