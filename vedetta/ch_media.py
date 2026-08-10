# -*- coding: utf-8 -*-
"""Video platforms and Wikipedia.

Three findings shape this module, and the code looks arbitrary without them:

* YouTube's ``timedtext`` endpoint is signed but gated. The watch page hands out
  the caption ``baseUrl`` to an anonymous client happily; fetching that URL then
  answers HTTP 200 from ``Server: video-timedtext`` with ``Content-Length: 0``.
  No error, no body, no format that changes it. The missing ingredient is a
  proof-of-origin token minted by YouTube's own JS runtime, and nothing in the
  standard library can produce one. The watch page is still worth parsing — it
  yields title, duration, channel and the whole caption track list for free — so
  vedetta reports all of that itself and defers only the transcript *text* to
  ``yt-dlp``, if the operator already installed it. vedetta never installs
  anything: an absent yt-dlp is reported, not fixed.
* ``api.bilibili.com`` answers HTTP 412 "request was banned" to vedetta's normal
  User-Agent, with or without a ``Referer``. It wants both a ``Referer`` and a UA
  starting with ``Mozilla/5.0``. It does *not* want the ``buvid3`` cookie the
  folklore calls for, which is fortunate, because :func:`net.fetch` refuses to
  send cookies. An honest ``Mozilla/5.0 (compatible; vedetta/1.0; ...)`` is
  accepted, so vedetta keeps naming itself instead of impersonating a browser.
* Wikipedia's REST API asks for nothing at all, which is why it is the short one.
"""

from __future__ import annotations

import glob
import json
import os
import re
import shutil
import subprocess
import tempfile
from html import unescape
from urllib.parse import parse_qs, quote, quote_plus, urlsplit

from .extract import decode_body, html_to_text
from .net import BlockedByProvider, FetchError, fetch
from .sanitize import new_nonce
from .sources import SourceResult, _fetch_with_backoff, _json_fetch, _pack

YOUTUBE_HOST = "www.youtube.com"
# Caption baseUrls come back pointing at www.youtube.com. They are still fetched
# through an allowlist rather than followed blindly, because the URL arrives
# inside a document YouTube controls and we do not.
YOUTUBE_HOSTS = ("www.youtube.com", "youtube.com")
YOUTUBE_DOMAINS = ("youtube.com", "youtu.be", "youtube-nocookie.com")

BILIBILI_HOST = "api.bilibili.com"
BILIBILI_REFERER = "https://www.bilibili.com/"
BILIBILI_UA = "Mozilla/5.0 (compatible; vedetta/1.0; +read-only public content fetcher)"

# A watch page is ~1.3 MB and the player JSON sits about 700 kB in, so the
# default 4 MB cap is already generous; the point of naming it is that a
# truncated body would be silently undecompressable rather than obviously short.
WATCH_MAX_BYTES = 6 * 1024 * 1024
YT_DLP_TIMEOUT = 120.0

_VIDEO_ID_RE = re.compile(r"^[A-Za-z0-9_-]{11}$")
_ID_IN_PATH_RE = re.compile(r"/(?:shorts|embed|live|v)/([A-Za-z0-9_-]{11})")
_PLAYER_JSON_RE = re.compile(r"ytInitialPlayerResponse\s*=\s*")
_CAPTION_LANG_RE = re.compile(r"^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8}){0,2}$")
_WIKI_LANG_RE = re.compile(r"^[a-z]{2,12}(-[a-z0-9]{2,12}){0,2}$")

_TIMEDTEXT_XML_RE = re.compile(r"<text[^>]*>(.*?)</text>", re.S)
_VTT_TAG_RE = re.compile(r"<[^>]*>")
_INLINE_CUE_TS_RE = re.compile(r"<\d{2}:\d{2}:\d{2}\.\d{3}>")
_HTML_TAG_RE = re.compile(r"<[^>]+>")


# --------------------------------------------------------------------------
# youtube — identifiers and the watch page
# --------------------------------------------------------------------------

def _video_id(video: str) -> str:
    """Accept a bare id or any YouTube URL shape, and never trust the result.

    The id is spliced into URLs and into a ``yt-dlp`` argv, so it is matched
    against the 11-character alphabet rather than merely extracted.
    """
    candidate = str(video or "").strip()
    if _VIDEO_ID_RE.match(candidate):
        return candidate
    if not candidate:
        raise FetchError("no video given")
    if "://" not in candidate:
        candidate = "https://" + candidate.lstrip("/")

    parts = urlsplit(candidate)
    host = (parts.hostname or "").lower().rstrip(".")
    if not (host in YOUTUBE_DOMAINS or host.endswith(tuple("." + d for d in YOUTUBE_DOMAINS))):
        raise FetchError(f"{video!r} is not a YouTube video id or URL")

    if host == "youtu.be" or host.endswith(".youtu.be"):
        found = parts.path.lstrip("/").split("/")[0]
    else:
        found = (parse_qs(parts.query).get("v") or [""])[0]
        if not found:
            match = _ID_IN_PATH_RE.search(parts.path)
            found = match.group(1) if match else ""

    if not _VIDEO_ID_RE.match(found):
        raise FetchError(f"no 11-character YouTube video id found in {video!r}")
    return found


def _watch_url(video_id: str) -> str:
    return f"https://{YOUTUBE_HOST}/watch?v={video_id}"


def _player_response(video_id: str) -> dict:
    """Pull ``ytInitialPlayerResponse`` out of the watch page HTML."""
    result = _fetch_with_backoff(
        _watch_url(video_id),
        allowed_hosts=list(YOUTUBE_HOSTS),
        max_bytes=WATCH_MAX_BYTES,
    )
    if result.status in (401, 403, 429):
        raise BlockedByProvider(
            f"youtube.com refused an unauthenticated watch-page request (HTTP {result.status}). "
            "vedetta holds no credentials by design, so there is no fallback."
        )
    if result.status >= 400:
        raise FetchError(f"youtube.com returned HTTP {result.status} for {video_id}")
    if result.truncated:
        raise FetchError(f"watch page for {video_id} exceeded the {WATCH_MAX_BYTES} byte cap")

    html = decode_body(result.body, result.content_type)
    decoder = json.JSONDecoder()
    # The name appears in several unrelated places in the page; take the first
    # occurrence that actually decodes into a player payload.
    for match in _PLAYER_JSON_RE.finditer(html):
        try:
            payload, _ = decoder.raw_decode(html, match.end())
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and ("videoDetails" in payload or "captions" in payload):
            return payload
    raise BlockedByProvider(
        f"the watch page for {video_id} carried no player payload — YouTube served a "
        "consent or bot wall to this anonymous request."
    )


def _simple_text(node: object) -> str | None:
    """YouTube writes the same string as ``simpleText`` or as a list of ``runs``."""
    if not isinstance(node, dict):
        return None
    if isinstance(node.get("simpleText"), str):
        return node["simpleText"]
    runs = node.get("runs")
    if isinstance(runs, list):
        joined = "".join(r.get("text", "") for r in runs if isinstance(r, dict))
        return joined or None
    return None


def _caption_tracks(player: dict) -> list[dict]:
    renderer = (player.get("captions") or {}).get("playerCaptionsTracklistRenderer") or {}
    return [t for t in (renderer.get("captionTracks") or []) if isinstance(t, dict)]


def _track_rows(tracks: list[dict]) -> list[dict]:
    return [
        {
            "language_code": t.get("languageCode"),
            "name": _simple_text(t.get("name")),
            "auto_generated": t.get("kind") == "asr",
            "translatable": t.get("isTranslatable"),
        }
        for t in tracks
    ]


def _pick_track(tracks: list[dict], lang: str) -> dict | None:
    """Exact language beats a prefix match, and a human track beats an ASR one."""
    if not tracks:
        return None
    wanted = lang.lower()
    base = wanted.split("-")[0]

    def rank(track: dict) -> tuple[int, int]:
        code = (track.get("languageCode") or "").lower()
        if code == wanted:
            distance = 0
        elif code.split("-")[0] == base:
            distance = 1
        else:
            distance = 2
        return distance, 1 if track.get("kind") == "asr" else 0

    return sorted(tracks, key=rank)[0]


# --------------------------------------------------------------------------
# youtube — caption payloads
# --------------------------------------------------------------------------

def _json3_to_text(payload: str) -> str:
    data = json.loads(payload)
    lines = []
    for event in data.get("events") or []:
        if not isinstance(event, dict):
            continue
        text = "".join(
            seg.get("utf8", "") for seg in (event.get("segs") or []) if isinstance(seg, dict)
        ).strip()
        if text:
            lines.append(text)
    return "\n".join(lines)


def _timedtext_xml_to_text(payload: str) -> str:
    """Read the legacy XML caption format with a regex, deliberately.

    An XML parser here would mean deciding what to do about entity declarations
    all over again; matching ``<text>`` bodies cannot expand anything. The double
    unescape is not a mistake: timedtext escapes the markup and then ships HTML
    entities inside it, so ``&amp;#39;`` has to be unwound twice to reach ``'``.
    """
    lines = []
    for match in _TIMEDTEXT_XML_RE.finditer(payload):
        line = unescape(unescape(match.group(1))).strip()
        if line:
            lines.append(line)
    return "\n".join(lines)


def _timedtext(base_url: str) -> str:
    """Fetch one caption track. Returns "" when YouTube answers 200 with nothing."""
    result = fetch(
        base_url + "&fmt=json3",
        allowed_hosts=list(YOUTUBE_HOSTS),
        accept="application/json,text/xml;q=0.9,*/*;q=0.5",
    )
    if result.status in (401, 403, 429):
        raise BlockedByProvider(
            f"youtube.com refused the caption track (HTTP {result.status})."
        )
    if result.status >= 400:
        return ""
    body = decode_body(result.body, result.content_type).strip()
    if not body:
        return ""
    if body[0] == "<":
        return _timedtext_xml_to_text(body)
    try:
        return _json3_to_text(body)
    except json.JSONDecodeError:
        raise FetchError("youtube.com returned a caption track that is neither JSON nor XML")


def _vtt_line(row: str) -> str:
    """Strip cue markup, including the second layer YouTube escapes into ``&lt;i&gt;``."""
    row = _VTT_TAG_RE.sub("", row)  # <c>, </c>, <00:00:01.234>, <i>
    return _VTT_TAG_RE.sub("", unescape(row)).strip()


def _vtt_to_text(vtt: str) -> str:
    """Flatten WebVTT to prose.

    YouTube's machine-generated captions scroll: every cue repeats the tail of the
    previous one and marks only the new words with inline ``<00:00:01.234><c>``
    tags. Dropping a line that repeats the line just emitted turns that back into
    readable text. Human-written captions have no such carry-over and may legitimately
    repeat a line — a song chorus does — so the rule is applied only when the inline
    tags identify the file as machine-generated.
    """
    rolling = "<c>" in vtt or _INLINE_CUE_TS_RE.search(vtt) is not None
    lines: list[str] = []
    for block in re.split(r"\n\s*\n", vtt):
        rows = block.splitlines()
        timing = next((i for i, row in enumerate(rows) if "-->" in row), None)
        if timing is None:
            continue
        for row in rows[timing + 1:]:
            row = _vtt_line(row)
            if not row or (rolling and lines and row == lines[-1]):
                continue
            lines.append(row)
    return "\n".join(lines)


def _yt_dlp_run(binary: str, video_id: str, source_flag: str, langs: str, lang: str) -> str:
    """One yt-dlp invocation. Returns the caption file's contents, or "" if it wrote none.

    Read-only by construction: ``--skip-download`` fetches no media, ``--no-config``
    ignores whatever the operator's yt-dlp config would otherwise add, output goes to a
    temporary directory that is removed on the way out, and the argv is a list, so
    nothing in it can reach a shell.
    """
    with tempfile.TemporaryDirectory(prefix="vedetta-yt-") as workdir:
        argv = [
            binary,
            "--skip-download", source_flag,
            "--sub-langs", langs, "--sub-format", "vtt",
            "--no-playlist", "--no-config", "--no-warnings", "--no-progress", "--quiet",
            "-o", os.path.join(workdir, "caption.%(ext)s"),
            _watch_url(video_id),
        ]
        try:
            done = subprocess.run(argv, capture_output=True, text=True, timeout=YT_DLP_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise FetchError(
                f"yt-dlp did not finish within {YT_DLP_TIMEOUT:.0f}s for {video_id}"
            ) from None
        except OSError as exc:
            raise FetchError(f"could not run yt-dlp: {exc}") from None

        files = glob.glob(os.path.join(workdir, "caption.*.vtt"))
        if not files:
            stderr = (done.stderr or "").strip()
            if stderr:
                raise FetchError(f"yt-dlp failed for {video_id}: {stderr.splitlines()[-1][:200]}")
            return ""
        exact = os.path.join(workdir, f"caption.{lang}.vtt")
        chosen = exact if exact in files else sorted(files)[0]
        with open(chosen, encoding="utf-8", errors="replace") as handle:
            return handle.read()


def _yt_dlp_captions(video_id: str, lang: str, *, auto: bool) -> str:
    """Get a caption file through a locally installed yt-dlp.

    Human and machine captions have to be asked for separately. YouTube sometimes
    names a human track after its track id — Despacito's English captions are
    ``en-nP7-2PuUl7o`` — so the human pass matches a prefix; the machine pass cannot
    afford to, because every "X translated from Y" pair also starts with the target
    code and asking for all of them earns a 429.
    """
    binary = shutil.which("yt-dlp")
    if binary is None:
        raise BlockedByProvider(
            "YouTube's timedtext endpoint answers HTTP 200 with an empty body unless the "
            "request carries a proof-of-origin token minted by its JavaScript runtime, and "
            "yt-dlp — which can mint one — is not installed. It is an optional local helper, "
            "never a vedetta dependency: install it yourself (brew install yt-dlp, or "
            "pipx install yt-dlp) if you want transcripts. Metadata and the caption track "
            "list work without it."
        )

    attempts = [("--write-auto-subs", f"{lang},{lang}-orig")]
    if not auto:
        attempts.insert(0, ("--write-subs", f"{lang}.*"))
    for source_flag, langs in attempts:
        vtt = _yt_dlp_run(binary, video_id, source_flag, langs, lang)
        if vtt.strip():
            return vtt
    raise FetchError(f"yt-dlp found no {lang} caption track for {video_id}")


# --------------------------------------------------------------------------
# youtube — public sources
# --------------------------------------------------------------------------

def youtube_transcript(video: str, lang: str = "en") -> SourceResult:
    """Transcript for one video, as fenced text.

    Metadata always comes from the watch page. The text comes from the caption
    ``baseUrl`` when YouTube serves it, and otherwise from a locally installed
    yt-dlp; ``meta["transcript_via"]`` says which, every time.
    """
    video_id = _video_id(video)
    if not _CAPTION_LANG_RE.match(str(lang or "")):
        raise FetchError(f"invalid caption language {lang!r}")
    nonce = new_nonce()
    url = _watch_url(video_id)

    player = _player_response(video_id)
    playability = (player.get("playabilityStatus") or {}).get("status")
    if playability and playability != "OK":
        raise BlockedByProvider(
            f"YouTube will not play {video_id} for an anonymous client "
            f"(playabilityStatus={playability}); vedetta cannot log in."
        )

    details = player.get("videoDetails") or {}
    tracks = _caption_tracks(player)
    if not tracks:
        raise FetchError(f"YouTube lists no caption tracks for {video_id}")
    chosen = _pick_track(tracks, lang) or {}
    # The track that exists wins over the one that was asked for, so that the text and
    # meta["language"] cannot disagree. It is YouTube's string, so it is re-validated
    # before it reaches an argv.
    found = str(chosen.get("languageCode") or "")
    track_lang = found if _CAPTION_LANG_RE.match(found) else lang

    via = "timedtext"
    text = _timedtext(str(chosen["baseUrl"])) if chosen.get("baseUrl") else ""
    if not text:
        via = "yt-dlp"
        text = _vtt_to_text(
            _yt_dlp_captions(video_id, track_lang, auto=chosen.get("kind") == "asr")
        )
    if not text.strip():
        raise FetchError(f"the {track_lang} caption track for {video_id} came back empty")

    return SourceResult(
        source="youtube.transcript",
        query=video_id,
        items=[_pack(text, f"{url} (transcript)", nonce, max_chars=200_000)],
        meta={
            "video_id": video_id,
            "title": details.get("title"),
            "channel": details.get("author"),
            "channel_id": details.get("channelId"),
            "duration_seconds": _as_int(details.get("lengthSeconds")),
            "requested_language": lang,
            "language": chosen.get("languageCode"),
            "auto_generated": chosen.get("kind") == "asr",
            "transcript_via": via,
            "track_count": len(tracks),
            "tracks": _track_rows(tracks),
            "url": url,
        },
    )


def youtube_video(video: str) -> SourceResult:
    """Metadata for one video: oEmbed for the reliable part, watch page for the rest."""
    video_id = _video_id(video)
    nonce = new_nonce()
    url = _watch_url(video_id)

    oembed: dict | None = None
    oembed_error: str | None = None
    try:
        oembed = _json_fetch(
            YOUTUBE_HOST, f"/oembed?url={quote(url, safe='')}&format=json"
        )
    except FetchError as exc:
        oembed_error = str(exc)

    player: dict | None = None
    player_error: str | None = None
    try:
        player = _player_response(video_id)
    except FetchError as exc:
        player_error = str(exc)

    if oembed is None and player is None:
        raise BlockedByProvider(
            f"YouTube gave up nothing for {video_id} — oembed: {oembed_error}; "
            f"watch page: {player_error}"
        )

    details = (player or {}).get("videoDetails") or {}
    micro = ((player or {}).get("microformat") or {}).get("playerMicroformatRenderer") or {}
    tracks = _caption_tracks(player or {})

    title = details.get("title") or (oembed or {}).get("title")
    description = details.get("shortDescription") or _simple_text(micro.get("description"))

    items = []
    if title:
        items.append(_pack(str(title), f"{url} (title)", nonce, max_chars=2_000))
    if description:
        items.append(_pack(str(description), f"{url} (description)", nonce, max_chars=20_000))

    return SourceResult(
        source="youtube.video",
        query=video_id,
        items=items,
        meta={
            "video_id": video_id,
            "title": title,
            "channel": details.get("author") or (oembed or {}).get("author_name"),
            "channel_id": details.get("channelId"),
            "channel_url": (oembed or {}).get("author_url") or micro.get("ownerProfileUrl"),
            "duration_seconds": _as_int(details.get("lengthSeconds")),
            "view_count": _as_int(details.get("viewCount") or micro.get("viewCount")),
            "publish_date": micro.get("publishDate"),
            "upload_date": micro.get("uploadDate"),
            "category": micro.get("category"),
            "is_live": details.get("isLiveContent"),
            "is_family_safe": micro.get("isFamilySafe"),
            "is_unlisted": micro.get("isUnlisted"),
            "caption_languages": [t.get("languageCode") for t in tracks],
            "thumbnail": (oembed or {}).get("thumbnail_url"),
            "url": url,
            "oembed": "ok" if oembed else oembed_error,
            "watch_page": "ok" if player else player_error,
        },
    )


def _as_int(value: object) -> int | None:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------
# wikipedia
# --------------------------------------------------------------------------

def wikipedia(title: str, lang: str = "en", *, full: bool = True) -> SourceResult:
    """Summary — and, unless *full* is off, the whole article — from the REST API.

    The language code selects the host, so it is validated before it becomes one.
    """
    name = str(title or "").strip().replace(" ", "_")
    if not name:
        raise FetchError("empty Wikipedia title")
    if not _WIKI_LANG_RE.match(str(lang or "")):
        raise FetchError(f"invalid Wikipedia language code {lang!r}")
    host = f"{lang}.wikipedia.org"
    nonce = new_nonce()
    encoded = quote(name, safe="")

    try:
        data = _json_fetch(host, f"/api/rest_v1/page/summary/{encoded}")
    except FetchError as exc:
        if "HTTP 404" in str(exc):
            raise FetchError(f"{host} has no page titled {title!r}") from None
        raise

    canonical = ((data.get("content_urls") or {}).get("desktop") or {}).get("page") \
        or f"https://{host}/wiki/{encoded}"

    items = []
    # The Wikidata short description and the lead extract are both editor-written
    # prose, so they get fenced rather than filed as metadata.
    summary = "\n\n".join(
        part for part in (data.get("description"), data.get("extract")) if part
    )
    if summary:
        items.append(_pack(summary, f"{canonical} (summary)", nonce, max_chars=20_000))

    article_chars = 0
    hidden = 0
    if full:
        result = fetch(f"https://{host}/api/rest_v1/page/html/{encoded}", allowed_hosts=[host])
        if result.status in (401, 403, 429):
            raise BlockedByProvider(f"{host} refused the article body (HTTP {result.status}).")
        if result.status < 400:
            text, _, hidden = html_to_text(decode_body(result.body, result.content_type))
            article_chars = len(text)
            if text:
                item = _pack(text, f"{canonical} (article)", nonce, max_chars=120_000)
                if hidden:
                    item.signals.append(f"hidden_html_blocks({hidden})")
                items.append(item)

    return SourceResult(
        source="wikipedia",
        query=title,
        items=items,
        meta={
            "title": data.get("title"),
            "normalized_title": data.get("titles", {}).get("canonical"),
            "lang": data.get("lang") or lang,
            "pageid": data.get("pageid"),
            "revision": data.get("revision"),
            "timestamp": data.get("timestamp"),
            "type": data.get("type"),
            "wikibase_item": data.get("wikibase_item"),
            "coordinates": data.get("coordinates"),
            "thumbnail": (data.get("thumbnail") or {}).get("source"),
            "url": canonical,
            "article_chars": article_chars,
            "hidden_blocks_dropped": hidden,
        },
    )


# --------------------------------------------------------------------------
# bilibili
# --------------------------------------------------------------------------

def _bilibili_json(path: str) -> dict:
    """Fetch from api.bilibili.com, which refuses a plain request.

    Two headers are enough — a ``Referer`` and a UA beginning with ``Mozilla/5.0``.
    The ``buvid3`` cookie usually cited as mandatory turned out not to be, which
    matters: :func:`net.fetch` refuses to send a ``Cookie`` header at all, and
    working around that would be worse than losing the source.
    """
    result = _fetch_with_backoff(
        f"https://{BILIBILI_HOST}{path}",
        allowed_hosts=[BILIBILI_HOST],
        accept="application/json",
        headers={"Referer": BILIBILI_REFERER, "User-Agent": BILIBILI_UA},
    )
    if result.status in (401, 403, 412, 429):
        raise BlockedByProvider(
            f"{BILIBILI_HOST} refused an unauthenticated request (HTTP {result.status}). "
            "Its gateway throttles anonymous clients per IP; vedetta holds no credentials "
            "by design, so there is no fallback."
        )
    if result.status >= 400:
        raise FetchError(f"{BILIBILI_HOST} returned HTTP {result.status}")

    try:
        payload = json.loads(decode_body(result.body, result.content_type))
    except json.JSONDecodeError:
        raise FetchError(f"{BILIBILI_HOST} returned a body that is not valid JSON") from None

    # The gateway also reports refusal in-band, with HTTP 200 over a -412 body.
    code = payload.get("code")
    if code in (-352, -412, -509, -799):
        raise BlockedByProvider(
            f"{BILIBILI_HOST} answered HTTP {result.status} carrying code {code} "
            f"({payload.get('message')!r}) — anonymous requests are being throttled by IP."
        )
    if code:
        raise FetchError(f"{BILIBILI_HOST} returned code {code}: {payload.get('message')!r}")
    return payload.get("data") or {}


def _strip_markup(value: object) -> str:
    """Search results arrive with the matched words wrapped in ``<em>``."""
    return unescape(_HTML_TAG_RE.sub("", str(value or ""))).strip()


def bilibili_search(query: str, limit: int = 10) -> SourceResult:
    """Video search on Bilibili."""
    nonce = new_nonce()
    data = _bilibili_json(
        f"/x/web-interface/search/type?search_type=video&keyword={quote_plus(query)}"
        f"&page=1&page_size={min(max(limit, 1), 50)}"
    )

    items, rows = [], []
    for video in (data.get("result") or [])[:limit]:
        if not isinstance(video, dict):
            continue
        bvid = str(video.get("bvid") or "")
        url = f"https://www.bilibili.com/video/{bvid}" if bvid else str(video.get("arcurl") or "")
        title = _strip_markup(video.get("title"))
        rows.append({
            "title": title,
            "bvid": bvid or None,
            "aid": video.get("aid"),
            "author": video.get("author"),
            "mid": video.get("mid"),
            "play": video.get("play"),
            "danmaku": video.get("video_review"),
            "favorites": video.get("favorites"),
            "duration": video.get("duration"),
            "pubdate": video.get("pubdate"),
            "category": video.get("typename"),
            "url": url,
        })
        text = "\n".join(filter(None, [title, _strip_markup(video.get("description"))]))
        if text:
            items.append(_pack(text, url or "https://www.bilibili.com", nonce, max_chars=8_000))

    return SourceResult(
        source="bilibili.search",
        query=query,
        items=items,
        meta={
            "total": data.get("numResults"),
            "pages": data.get("numPages"),
            "results": rows,
        },
    )
