"""Bounded CSV and TSV inspection without modifying the input."""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from .errors import CsvShieldError, CsvShieldLimitError
from .sanitizer import (
    HIDDEN_CHARS,
    analyze_cell,
    header_has_control_chars,
    is_forbidden_header,
)

__all__ = [
    "DEFAULT_MAX_CELL_BYTES",
    "DEFAULT_MAX_COLS",
    "DEFAULT_MAX_ROWS",
    "DEFAULT_MAX_TOTAL_BYTES",
    "CsvShieldReport",
    "Finding",
    "inspect_csv",
]

DEFAULT_MAX_ROWS = 10_000
DEFAULT_MAX_COLS = 1_000
DEFAULT_MAX_CELL_BYTES = 65_536
DEFAULT_MAX_TOTAL_BYTES = 8_388_608


@dataclass(frozen=True)
class Finding:
    """One problem located in the input.

    ``row`` and ``column`` are 1 based to match spreadsheet coordinates.
    ``trigger`` is the offending character, or None for header policy
    findings. ``preview`` is an escaped, length limited copy of the cell.
    """

    row: int
    column: int
    kind: str
    detail: str
    trigger: Optional[str] = None
    preview: str = ""


@dataclass(frozen=True)
class CsvShieldReport:
    """Result of :func:`inspect_csv`."""

    findings: Tuple[Finding, ...]
    row_count: int
    column_count: int
    has_header: bool

    @property
    def clean(self) -> bool:
        return not self.findings

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "clean": self.clean,
            "row_count": self.row_count,
            "column_count": self.column_count,
            "has_header": self.has_header,
            "finding_count": self.finding_count,
            "findings": [
                {
                    "row": finding.row,
                    "column": finding.column,
                    "kind": finding.kind,
                    "detail": finding.detail,
                    "trigger": finding.trigger,
                    "preview": finding.preview,
                }
                for finding in self.findings
            ],
        }


def _check_limit(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError("%s must be a positive integer, got %r" % (name, value))
    return value


def _escape_preview(text: str, limit: int = 60) -> str:
    pieces = []
    used = 0
    for ch in text:
        if used >= limit:
            pieces.append("...")
            break
        code = ord(ch)
        if ch == "\r":
            pieces.append("\\r")
        elif ch == "\n":
            pieces.append("\\n")
        elif ch == "\t":
            pieces.append("\\t")
        elif ch == "\\":
            pieces.append("\\\\")
        elif code < 0x20 or code == 0x7F:
            pieces.append("\\x%02x" % code)
        elif ch in HIDDEN_CHARS or 0x80 <= code <= 0x9F:
            pieces.append("\\u%04x" % code)
        else:
            pieces.append(ch)
        used += 1
    return "".join(pieces)


def inspect_csv(
    text: str,
    *,
    max_rows: int = DEFAULT_MAX_ROWS,
    max_cols: int = DEFAULT_MAX_COLS,
    max_cell_bytes: int = DEFAULT_MAX_CELL_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    has_header: bool = True,
    delimiter: str = ",",
    quotechar: str = '"',
) -> CsvShieldReport:
    """Audit CSV or TSV text for CWE-1236 and header attacks.

    The parser never executes or rewrites content. Inputs larger than
    ``max_total_bytes`` (UTF-8), rows beyond ``max_rows``, fields beyond
    ``max_cols`` and individual cells beyond ``max_cell_bytes`` raise
    :class:`CsvShieldLimitError`. A cell larger than the parser field limit
    reported by :func:`csv.field_size_limit` also raises
    :class:`CsvShieldLimitError`, because the standard library parser stops
    before the per cell check can run. Malformed quoting raises
    :class:`CsvShieldError`.

    Findings are sorted by row, column and kind, so identical input always
    produces an identical report.
    """
    if not isinstance(text, str):
        raise TypeError("text must be str, got %s" % type(text).__name__)
    max_rows = _check_limit("max_rows", max_rows)
    max_cols = _check_limit("max_cols", max_cols)
    max_cell_bytes = _check_limit("max_cell_bytes", max_cell_bytes)
    max_total_bytes = _check_limit("max_total_bytes", max_total_bytes)

    if not isinstance(delimiter, str) or len(delimiter) != 1:
        raise ValueError("delimiter must be a single character")
    if not isinstance(quotechar, str) or len(quotechar) != 1:
        raise ValueError("quotechar must be a single character")
    if delimiter in "\r\n":
        raise ValueError("delimiter must not be a newline character")
    if quotechar in "\r\n":
        raise ValueError("quotechar must not be a newline character")
    if delimiter == quotechar:
        raise ValueError("delimiter and quotechar must differ")

    try:
        total_bytes = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise CsvShieldError(
            "text contains surrogate code points that cannot be encoded as UTF-8"
        ) from None
    if total_bytes > max_total_bytes:
        raise CsvShieldLimitError(
            "input is %d bytes, max_total_bytes is %d"
            % (total_bytes, max_total_bytes)
        )

    findings = []
    row_count = 0
    column_count = 0
    header_seen = not has_header
    reader = csv.reader(
        io.StringIO(text, newline=""),
        delimiter=delimiter,
        quotechar=quotechar,
        strict=True,
    )

    try:
        for row in reader:
            row_count += 1
            if row_count > max_rows:
                raise CsvShieldLimitError(
                    "row %d exceeds max_rows %d" % (row_count, max_rows)
                )
            if len(row) > max_cols:
                raise CsvShieldLimitError(
                    "row %d has %d columns, max_cols is %d"
                    % (row_count, len(row), max_cols)
                )
            if len(row) > column_count:
                column_count = len(row)

            is_header_row = False
            if not header_seen and any(cell.strip() for cell in row):
                is_header_row = True
                header_seen = True

            for column, cell in enumerate(row, start=1):
                cell_bytes = len(cell.encode("utf-8"))
                if cell_bytes > max_cell_bytes:
                    raise CsvShieldLimitError(
                        "cell at row %d column %d is %d bytes, max_cell_bytes is %d"
                        % (row_count, column, cell_bytes, max_cell_bytes)
                    )

                if is_header_row:
                    if header_has_control_chars(cell):
                        findings.append(
                            Finding(
                                row=row_count,
                                column=column,
                                kind="header_control",
                                detail="header contains control or invisible characters",
                                preview=_escape_preview(cell),
                            )
                        )
                    if is_forbidden_header(cell):
                        findings.append(
                            Finding(
                                row=row_count,
                                column=column,
                                kind="header_attack",
                                detail="header uses a forbidden object graph name",
                                preview=_escape_preview(cell),
                            )
                        )

                analysis = analyze_cell(cell)
                if analysis.dangerous:
                    if analysis.kind == "smuggling":
                        detail = (
                            "cell contains an embedded line that begins with "
                            "a formula trigger"
                        )
                        kind = "newline_smuggling"
                    elif analysis.kind == "compat":
                        detail = (
                            "cell contains a Unicode compatibility variant "
                            "that folds to a formula trigger"
                        )
                        kind = "formula_injection"
                    else:
                        detail = "cell begins with a formula trigger"
                        kind = "formula_injection"
                    findings.append(
                        Finding(
                            row=row_count,
                            column=column,
                            kind=kind,
                            detail=detail,
                            trigger=analysis.trigger,
                            preview=_escape_preview(cell),
                        )
                    )
    except csv.Error as exc:
        message = str(exc)
        if "field larger than field limit" in message:
            raise CsvShieldLimitError(
                "a cell near line %d exceeds the parser field limit of %d "
                "bytes, so it cannot be inspected"
                % (reader.line_num, csv.field_size_limit())
            ) from None
        raise CsvShieldError(
            "malformed CSV at line %d: %s" % (reader.line_num, message)
        ) from None

    findings.sort(key=lambda item: (item.row, item.column, item.kind))
    return CsvShieldReport(
        findings=tuple(findings),
        row_count=row_count,
        column_count=column_count,
        has_header=has_header,
    )
