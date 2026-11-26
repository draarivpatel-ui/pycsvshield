"""Exception types raised by pycsvshield.

Every exception derives from :class:`CsvShieldError`, which itself derives
from :class:`ValueError` so callers that already validate input with
``except ValueError`` keep working.
"""

from __future__ import annotations

__all__ = [
    "CsvShieldError",
    "CsvShieldHeaderError",
    "CsvShieldLimitError",
]


class CsvShieldError(ValueError):
    """Base class for all pycsvshield failures."""


class CsvShieldLimitError(CsvShieldError):
    """Raised when a parsing or inspection resource bound is exceeded."""


class CsvShieldHeaderError(CsvShieldError):
    """Raised when a header name violates the header policy."""
