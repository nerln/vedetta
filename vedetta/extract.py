# -*- coding: utf-8 -*-
"""HTML to text, using only the standard library.

Deliberately no third-party readability/markdown dependency: every parser added
here is another maintainer who can push code into this machine. ``html.parser``
ships with Python and is enough to drop markup and keep prose.

Content inside ``script``, ``style``, ``template`` and ``noscript`` is discarded
rather than rendered, and so are HTML comments. Those are the standard hiding
places for text meant for a machine reader but not a human one.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser

_DROP_CONTENT = {"script", "style", "template", "noscript", "svg", "canvas", "iframe"}
_BLOCK = {
    "p", "div", "section", "article", "header", "footer", "main", "aside", "nav",
    "h1", "h2", "h3", "h4", "h5", "h6", "li", "tr", "br", "hr", "blockquote",
    "pre", "table", "thead", "tbody", "ul", "ol", "dl", "dt", "dd", "figure",
    "figcaption", "form", "fieldset", "address", "details", "summary",
}
_HEADINGS = {"h1": "# ", "h2": "## ", "h3": "### ", "h4": "#### ", "h5": "##### ", "h6": "###### "}

# Attributes that carry text a human never sees but a model would read.
_HIDDEN_ATTR = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
    r"opacity\s*:\s*0|text-indent\s*:\s*-\d{4}", re.I
)


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.title: str | None = None
        self._drop_depth = 0
        self._hidden_depth = 0
        self._in_title = False
        self.hidden_blocks = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        tag = tag.lower()
        if tag in _DROP_CONTENT:
            self._drop_depth += 1
            return
        if self._drop_depth:
            return

        attr_map = {k.lower(): (v or "") for k, v in attrs}
        style = attr_map.get("style", "")
        hidden = (
            "hidden" in attr_map
            or attr_map.get("aria-hidden", "").lower() == "true"
            or _HIDDEN_ATTR.search(style) is not None
        )
        if hidden:
            self._hidden_depth += 1
            self.hidden_blocks += 1
            return

        if tag == "title":
            self._in_title = True
        elif tag in _HEADINGS:
            self.parts.append("\n\n" + _HEADINGS[tag])
        elif tag in _BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in _DROP_CONTENT:
            self._drop_depth = max(0, self._drop_depth - 1)
            return
        if self._drop_depth:
            return
        if self._hidden_depth:
            self._hidden_depth = max(0, self._hidden_depth - 1)
            return
        if tag == "title":
            self._in_title = False
        elif tag in _BLOCK or tag in _HEADINGS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._drop_depth or self._hidden_depth:
            return
        if self._in_title and self.title is None:
            self.title = data.strip() or None
            return
        if data.strip():
            self.parts.append(data)

    def handle_comment(self, data: str) -> None:
        # Never rendered. Comments are a classic carrier for instructions
        # addressed at automated readers.
        return

    def error(self, message: str) -> None:  # pragma: no cover - py3.9 compat shim
        return


def html_to_text(html: str) -> tuple[str, str | None, int]:
    """Return ``(text, title, hidden_block_count)``."""
    parser = _TextExtractor()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        # A malformed document must degrade to "less text", never to an exception
        # that hides the page entirely.
        pass
    text = "".join(parser.parts)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r" *\n *", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip(), parser.title, parser.hidden_blocks


def decode_body(body: bytes, content_type: str = "") -> str:
    """Decode bytes using the declared charset, falling back to UTF-8 replacement."""
    charset = ""
    if "charset=" in content_type.lower():
        charset = content_type.lower().split("charset=", 1)[1].split(";")[0].strip()
    for candidate in (charset, "utf-8"):
        if not candidate:
            continue
        try:
            return body.decode(candidate)
        except (LookupError, UnicodeDecodeError):
            continue
    return body.decode("utf-8", errors="replace")
