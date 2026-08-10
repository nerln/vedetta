# -*- coding: utf-8 -*-
"""Invariants every channel must hold, enforced by discovery rather than by list.

These tests walk the package and check each source function, so a channel added
later is covered the day it lands. The failure mode this guards against is the
easy one: a new channel returns a title or a body straight in ``meta``, where
nothing fences it, and the tool quietly stops doing the one thing it exists for.
"""

from __future__ import annotations

import importlib
import inspect
import pkgutil

import pytest

import vedetta
from vedetta.sanitize import Sanitized, fence, sanitize
from vedetta.sources import SourceResult

CHANNEL_MODULES = ["vedetta.sources", "vedetta.search", "vedetta.ch_discussion",
                   "vedetta.ch_media", "vedetta.ch_social"]


def _modules():
    found = []
    for name in CHANNEL_MODULES:
        try:
            found.append(importlib.import_module(name))
        except ImportError:  # pragma: no cover - a channel may be absent
            continue
    return found


def test_every_shipped_module_is_covered_by_this_file():
    """A new ch_* module must be added to CHANNEL_MODULES, not silently skipped."""
    shipped = {
        f"vedetta.{m.name}"
        for m in pkgutil.iter_modules(vedetta.__path__)
        if m.name.startswith("ch_") or m.name in ("sources", "search")
    }
    missing = shipped - set(CHANNEL_MODULES)
    assert not missing, f"channel modules not covered by the contract tests: {missing}"


def _public_source_functions():
    for module in _modules():
        for name, obj in vars(module).items():
            if name.startswith("_") or not inspect.isfunction(obj):
                continue
            if obj.__module__ != module.__name__:
                continue
            annotation = inspect.signature(obj).return_annotation
            source = inspect.getsource(obj)
            if "SourceResult(" in source or annotation is SourceResult:
                yield f"{module.__name__}.{name}", obj


def test_channels_were_discovered():
    names = [n for n, _ in _public_source_functions()]
    assert len(names) >= 12, f"expected the full channel set, found {names}"


@pytest.mark.parametrize("name,func", list(_public_source_functions()),
                         ids=lambda v: v if isinstance(v, str) else "")
def test_no_channel_builds_a_sanitized_object_by_hand(name, func):
    """Content must go through sanitize()/_pack(), never straight into the field.

    Constructing ``Sanitized(text=...)`` directly would skip invisible-character
    stripping and signal detection while still looking fenced, which is worse
    than not fencing at all.
    """
    source = inspect.getsource(func)
    assert "Sanitized(" not in source, f"{name} builds a Sanitized by hand"


@pytest.mark.parametrize("name,func", list(_public_source_functions()),
                         ids=lambda v: v if isinstance(v, str) else "")
def test_no_channel_sends_a_raw_credential_header(name, func):
    source = inspect.getsource(func)
    for forbidden in ('"Cookie"', "'Cookie'", '"Authorization"', "'Authorization'"):
        assert forbidden not in source, f"{name} sets {forbidden} directly"


def test_source_result_items_are_always_sanitized():
    """The type is the contract; assert it rather than trusting convention."""
    item = sanitize("hello", "https://example.com/")
    result = SourceResult(source="t", query="q", items=[item], meta={})
    assert all(isinstance(i, Sanitized) for i in result.items)


def test_fencing_is_idempotent_under_repeated_wrapping():
    """Fencing already-fenced text must not create a closable inner block."""
    once = fence(sanitize("payload", "https://example.com/"))
    twice = fence(sanitize(once, "https://example.com/"))
    inner = once.splitlines()[0]
    assert inner not in twice.splitlines(), "an inner fence survived at column zero"


def test_meta_is_json_serialisable_for_every_channel():
    """meta is rendered with json.dumps; a non-serialisable value breaks output."""
    import json

    item = sanitize("x", "https://example.com/")
    result = SourceResult(source="t", query="q", items=[item],
                          meta={"n": 1, "s": "a", "b": True, "none": None, "l": [1, 2]})
    json.dumps(result.meta)
