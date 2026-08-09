# -*- coding: utf-8 -*-
"""vedetta — public internet reach for AI agents, without an instruction channel."""

__version__ = "1.0.0"

from .net import FetchError, fetch, validate_url  # noqa: F401
from .sanitize import Sanitized, fence, sanitize, to_dict  # noqa: F401

__all__ = [
    "FetchError", "fetch", "validate_url",
    "Sanitized", "sanitize", "fence", "to_dict",
    "__version__",
]
