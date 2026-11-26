"""pycsvshield: CWE-1236 CSV and TSV formula injection defense.

The package has no dependencies outside the Python standard library and
performs no implicit file access. Writers accept any file like object that
the standard library ``csv`` module accepts.
"""

from __future__ import annotations

from .audit import CsvShieldReport, Finding, inspect_csv
from .errors import CsvShieldError, CsvShieldHeaderError, CsvShieldLimitError
from .sanitizer import (
    SANITIZE_MODES,
    TRIGGERS,
    CellAnalysis,
    analyze_cell,
    detect_trigger,
    header_has_control_chars,
    is_dangerous,
    is_forbidden_header,
    sanitize_cell,
    sanitize_header,
    sanitize_row,
    sanitize_rows,
)
from .writers import (
    SafeCsvWriter,
    SafeDictWriter,
    dumps_safe_csv,
    dumps_safe_csv_dicts,
)

__version__ = "1.0.0"

__all__ = [
    "SANITIZE_MODES",
    "TRIGGERS",
    "CellAnalysis",
    "CsvShieldError",
    "CsvShieldHeaderError",
    "CsvShieldLimitError",
    "CsvShieldReport",
    "Finding",
    "SafeCsvWriter",
    "SafeDictWriter",
    "__version__",
    "analyze_cell",
    "detect_trigger",
    "dumps_safe_csv",
    "dumps_safe_csv_dicts",
    "header_has_control_chars",
    "inspect_csv",
    "is_dangerous",
    "is_forbidden_header",
    "sanitize_cell",
    "sanitize_header",
    "sanitize_row",
    "sanitize_rows",
]
