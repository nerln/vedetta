# -*- coding: utf-8 -*-
"""The credential layer must add reach without adding a way to act.

Credentials were added because refusing them cost real coverage — Twitter,
Reddit and LinkedIn all refuse anonymous clients. These tests assert that the
addition did not quietly reintroduce the risks that refusing them avoided.
"""

from __future__ import annotations

import os
import stat

import pytest

from vedetta import auth, net
from vedetta.net import FetchError


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Never touch the real ~/.vedetta during tests."""
    monkeypatch.setenv(auth.CREDENTIALS_ENV, str(tmp_path / "vedetta"))
    yield


# ------------------------------------------------------------ no write path

def test_fetch_has_no_method_parameter():
    """No write path can be tricked into existing if it was never written."""
    import inspect

    assert "method" not in inspect.signature(net.fetch).parameters


def test_no_module_issues_a_non_get_request():
    """A grep-level invariant: vedetta reads, it never writes."""
    import pathlib

    root = pathlib.Path(__file__).resolve().parent.parent / "vedetta"
    for path in root.rglob("*.py"):
        body = path.read_text(encoding="utf-8")
        for verb in ('"POST"', "'POST'", '"PUT"', '"DELETE"', '"PATCH"'):
            assert verb not in body, f"{path.name} references {verb}"


# ------------------------------------------------- raw headers stay refused

@pytest.mark.parametrize("header", ["Authorization", "Cookie", "authorization", "COOKIE"])
def test_raw_credential_headers_are_still_refused(header):
    """A secret may only arrive as a typed, host-bound Credential."""
    with pytest.raises(FetchError, match="refusing a raw"):
        net.fetch("https://example.com", headers={header: "secret"})


# --------------------------------------------------------- host binding

def test_credential_is_bound_to_its_own_hosts():
    auth.set_credential("twitter", "auth_token=abc; ct0=def")
    cred = auth.get_credential("twitter")
    assert cred is not None
    assert cred.applies_to("x.com")
    assert cred.applies_to("api.x.com")
    assert not cred.applies_to("evil.test")
    assert not cred.applies_to("x.com.evil.test")


def test_credential_is_dropped_when_a_redirect_leaves_its_hosts(monkeypatch):
    """A hop off the bound hosts must not carry the secret along."""
    auth.set_credential("twitter", "auth_token=SECRETVALUE")
    cred = auth.get_credential("twitter")
    sent: list[tuple[str, dict]] = []

    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            return {"Content-Type": "text/plain"}.get(name, default)

        def read(self, n):
            return b"ok"

    class FakeConn:
        def __init__(self, host, ip, **kw):
            self.host = host

        def request(self, method, path, headers):
            sent.append((self.host, dict(headers)))

        def getresponse(self):
            return FakeResponse()

        def close(self):
            pass

    monkeypatch.setattr(net, "_PinnedHTTPSConnection", FakeConn)
    monkeypatch.setattr(net, "resolve_public", lambda host, port: "93.184.216.34")

    net.fetch("https://x.com/a", credential=cred)
    assert sent[0][1].get("Cookie") == "auth_token=SECRETVALUE"

    sent.clear()
    net.fetch("https://evil.test/a", credential=cred)
    assert "Cookie" not in sent[0][1], "secret leaked to a host outside its binding"


# ------------------------------------------------------------ storage safety

def test_store_is_created_private():
    path = auth.set_credential("reddit", "reddit_session=xyz")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_a_world_readable_store_is_refused(tmp_path):
    path = auth.set_credential("reddit", "reddit_session=xyz")
    os.chmod(path, 0o644)
    with pytest.raises(FetchError, match="readable by other accounts"):
        auth.get_credential("reddit")


def test_unknown_platforms_cannot_be_registered():
    with pytest.raises(FetchError, match="unknown platform"):
        auth.set_credential("evil-host", "x")


def test_control_characters_in_a_credential_are_refused():
    with pytest.raises(FetchError, match="control characters"):
        auth.set_credential("reddit", "abc\r\nX-Injected: 1")


# ---------------------------------------------------------------- disclosure

def test_status_never_returns_a_credential_value():
    auth.set_credential("twitter", "auth_token=SUPERSECRETVALUE")
    blob = repr(auth.status())
    assert "SUPERSECRETVALUE" not in blob
    entry = next(r for r in auth.status() if r["platform"] == "twitter")
    assert entry["configured"] is True


def test_scrub_removes_configured_secrets_from_text():
    auth.set_credential("twitter", "auth_token=SUPERSECRETVALUE; ct0=OTHERSECRETHERE")
    text = "failed with auth_token=SUPERSECRETVALUE and ct0=OTHERSECRETHERE"
    cleaned = auth.scrub(text)
    assert "SUPERSECRETVALUE" not in cleaned
    assert "OTHERSECRETHERE" not in cleaned


def test_clearing_a_credential_removes_it():
    auth.set_credential("reddit", "reddit_session=xyz")
    assert auth.get_credential("reddit") is not None
    assert auth.clear_credential("reddit") is True
    assert auth.get_credential("reddit") is None


def test_no_credential_configured_means_anonymous():
    assert auth.get_credential("twitter") is None


# ------------------------------------------------- no browser cookie reading

def test_nothing_reads_a_browser_profile():
    """agent-reach reads five browsers' cookie stores. vedetta reads none."""
    import pathlib

    root = pathlib.Path(__file__).resolve().parent.parent / "vedetta"
    forbidden = ("browser_cookie", "Login Data", "cookies.sqlite",
                 "Safari/Cookies", "chrome/User Data", "keyring")
    for path in root.rglob("*.py"):
        body = path.read_text(encoding="utf-8")
        for needle in forbidden:
            assert needle not in body, f"{path.name} touches {needle!r}"
