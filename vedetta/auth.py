# -*- coding: utf-8 -*-
"""Optional, read-only, host-bound credentials.

The anti-injection design and authentication are orthogonal concerns, and
conflating them cost real coverage: Twitter, Reddit, Instagram and LinkedIn all
refuse anonymous clients, and refusing to hold any credential at all meant
refusing those platforms entirely. Fetched content is fenced whether or not the
fetch was authenticated, so the fence is unaffected by what follows.

What credentials *do* introduce is a different risk class — theft of the secret,
and actions taken with it. Those are addressed structurally rather than by
policy:

* **There is no write path.** vedetta issues GET only; ``net.fetch`` has no
  method parameter to set. A stolen-agent scenario cannot post, delete, follow
  or DM, because no such code exists to be tricked into running.
* **Credentials are never harvested.** Nothing here reads Chrome, Firefox, Safari
  or any browser profile. The user pastes a value in, one platform at a time.
  agent-reach reads five browsers' cookie stores; vedetta reads none.
* **Each credential is bound to its hosts** and is dropped the moment a redirect
  leaves them, so a hop to an attacker's domain cannot carry the secret along.
* **Values never reach output.** They are scrubbed from rendered results and
  from exception messages, and ``auth status`` reports presence, never content.

Storage is ``~/.vedetta/credentials.json`` at mode 0600 inside a 0700 directory.
"""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from .net import FetchError

CREDENTIALS_ENV = "VEDETTA_HOME"


@dataclass(frozen=True)
class Credential:
    """A secret plus the exact hosts it may be sent to."""

    platform: str
    header: str
    value: str
    hosts: tuple[str, ...]

    def applies_to(self, host: str) -> bool:
        from .net import host_allowed

        return host_allowed(host, self.hosts)


# Only these platforms can be configured. An open-ended store would let a
# caller register a credential for any host, which is how a secret ends up
# somewhere it was never meant to go.
PLATFORMS: dict[str, dict] = {
    "twitter": {
        "header": "Cookie",
        "hosts": ("x.com", "twitter.com", "api.x.com", "api.twitter.com"),
        "hint": "auth_token=<value>; ct0=<value>",
        "note": "Read from your browser's devtools; vedetta will not read them for you.",
    },
    "reddit": {
        "header": "Cookie",
        "hosts": ("reddit.com", "www.reddit.com", "oauth.reddit.com"),
        "hint": "reddit_session=<value>",
        "note": "Reddit refuses anonymous JSON; a session cookie restores read access.",
    },
    "github": {
        "header": "Authorization",
        "hosts": ("api.github.com", "github.com"),
        "hint": "Bearer ghp_xxx  (a token with NO scopes is enough for rate limits)",
        "note": "Only raises the rate limit; public data needs no token.",
    },
    "linkedin": {
        "header": "Cookie",
        "hosts": ("linkedin.com", "www.linkedin.com"),
        "hint": "li_at=<value>",
        "note": "LinkedIn aggressively rate-limits automated reads.",
    },
    "instagram": {
        "header": "Cookie",
        "hosts": ("instagram.com", "www.instagram.com", "i.instagram.com"),
        "hint": "sessionid=<value>",
        "note": "",
    },
    "bilibili": {
        "header": "Cookie",
        "hosts": ("bilibili.com", "api.bilibili.com", "www.bilibili.com"),
        "hint": "SESSDATA=<value>; buvid3=<value>",
        "note": "buvid3 alone lifts the HTTP 412 on search.",
    },
    "xueqiu": {
        "header": "Cookie",
        "hosts": ("xueqiu.com", "stock.xueqiu.com"),
        "hint": "xq_a_token=<value>",
        "note": "",
    },
}


def home() -> Path:
    return Path(os.environ.get(CREDENTIALS_ENV) or (Path.home() / ".vedetta"))


def _store_path() -> Path:
    return home() / "credentials.json"


def _ensure_private_dir() -> Path:
    directory = home()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(directory, 0o700)
    return directory


def _read_store() -> dict:
    path = _store_path()
    if not path.exists():
        return {}
    if os.name != "nt":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise FetchError(
                f"{path} is readable by other accounts (mode {mode:04o}); "
                f"refusing to load. Fix with: chmod 600 {path}"
            )
    try:
        return json.loads(path.read_text(encoding="utf-8")) or {}
    except (OSError, json.JSONDecodeError) as exc:
        raise FetchError(f"cannot read credential store: {type(exc).__name__}") from None


def _write_store(data: dict) -> Path:
    _ensure_private_dir()
    path = _store_path()
    # Create with 0600 already set rather than chmod-ing after writing, so the
    # secret is never briefly world-readable on disk.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        if os.name != "nt" and hasattr(os, "fchmod"):
            os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
    except BaseException:
        os.close(fd) if not os.path.exists(path) else None
        raise
    return path


def set_credential(platform: str, value: str) -> Path:
    platform = str(platform or "").lower().strip()
    if platform not in PLATFORMS:
        raise FetchError(
            f"unknown platform {platform!r}; known: {', '.join(sorted(PLATFORMS))}"
        )
    value = str(value or "").strip()
    if not value:
        raise FetchError("empty credential value")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise FetchError("credential contains control characters; refused")

    store = _read_store()
    store[platform] = {"value": value}
    return _write_store(store)


def clear_credential(platform: str) -> bool:
    store = _read_store()
    if platform in store:
        del store[platform]
        _write_store(store)
        return True
    return False


def get_credential(platform: str) -> Credential | None:
    spec = PLATFORMS.get(platform)
    if spec is None:
        return None
    entry = _read_store().get(platform)
    if not entry or not entry.get("value"):
        return None
    return Credential(
        platform=platform,
        header=spec["header"],
        value=str(entry["value"]),
        hosts=tuple(spec["hosts"]),
    )


def status() -> list[dict]:
    """Presence only. This function must never return a credential value."""
    store = _read_store()
    return [
        {
            "platform": name,
            "configured": bool(store.get(name, {}).get("value")),
            "header": spec["header"],
            "hosts": list(spec["hosts"]),
            "hint": spec["hint"],
            "note": spec["note"],
        }
        for name, spec in sorted(PLATFORMS.items())
    ]


def scrub(text: object) -> str:
    """Remove every configured secret from *text* before it is shown."""
    out = str(text)
    for name in PLATFORMS:
        entry = _read_store().get(name) or {}
        value = str(entry.get("value") or "")
        if len(value) >= 8:
            out = out.replace(value, f"<{name}-credential-redacted>")
            # Cookie strings are pasted as `k=v; k2=v2`; redact each part too,
            # since a channel may send only one of them.
            for piece in value.replace(";", " ").split():
                if len(piece) >= 12:
                    out = out.replace(piece, f"<{name}-credential-redacted>")
    return out
