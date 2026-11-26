"""Drop in safe replacements for the standard library csv writers."""

from __future__ import annotations

import csv
import io
from typing import Any, Iterable, List, Mapping, Optional, Sequence

from .sanitizer import SANITIZE_MODES, sanitize_cell, sanitize_header, sanitize_row

__all__ = [
    "SafeCsvWriter",
    "SafeDictWriter",
    "dumps_safe_csv",
    "dumps_safe_csv_dicts",
]


def _check_mode(mode: str) -> None:
    if mode not in SANITIZE_MODES:
        raise ValueError(
            "mode must be one of %s, got %r" % (", ".join(SANITIZE_MODES), mode)
        )


class SafeCsvWriter:
    """A ``csv.writer`` compatible writer that neutralizes every cell.

    The object exposes ``writerow`` and ``writerows`` with the same return
    values as :func:`csv.writer`. Because the standard library ``csv.writer``
    is a factory function and not a class, this is a duck typed wrapper
    rather than a subclass.
    """

    def __init__(
        self,
        csvfile: Any,
        *,
        mode: str = "prefix",
        preserve_numbers: bool = True,
        dialect: str = "excel",
        **fmtparams: Any,
    ) -> None:
        _check_mode(mode)
        self.mode = mode
        self.preserve_numbers = preserve_numbers
        self._writer = csv.writer(csvfile, dialect=dialect, **fmtparams)

    @property
    def dialect(self) -> Any:
        return self._writer.dialect

    def writerow(self, row: Iterable[Any]) -> Any:
        return self._writer.writerow(
            sanitize_row(
                row,
                mode=self.mode,
                preserve_numbers=self.preserve_numbers,
            )
        )

    def writerows(self, rows: Iterable[Iterable[Any]]) -> None:
        for row in rows:
            self.writerow(row)


class SafeDictWriter:
    """A ``csv.DictWriter`` compatible writer with protected headers.

    Header names are validated when the writer is created, so a forbidden
    object graph name fails before any bytes are written. Formula triggers in
    headers are neutralized, and control or invisible characters are removed.
    """

    def __init__(
        self,
        csvfile: Any,
        fieldnames: Iterable[str],
        *,
        mode: str = "prefix",
        preserve_numbers: bool = True,
        restval: Any = "",
        extrasaction: str = "raise",
        dialect: str = "excel",
        **fmtparams: Any,
    ) -> None:
        _check_mode(mode)
        action = extrasaction.lower()
        if action not in ("raise", "ignore"):
            raise ValueError(
                "extrasaction (%s) must be 'raise' or 'ignore'" % extrasaction
            )
        self.mode = mode
        self.preserve_numbers = preserve_numbers
        self.restval = restval
        self.extrasaction = action
        self._fieldnames: List[str] = list(fieldnames)
        self._fieldname_set = set(self._fieldnames)
        self._header = tuple(
            sanitize_header(name, mode=mode) for name in self._fieldnames
        )
        self._writer = csv.writer(csvfile, dialect=dialect, **fmtparams)

    @property
    def fieldnames(self) -> List[str]:
        return list(self._fieldnames)

    def writeheader(self) -> Any:
        return self._writer.writerow(self._header)

    def writerow(self, rowdict: Mapping[str, Any]) -> Any:
        extras = [key for key in rowdict if key not in self._fieldname_set]
        if extras and self.extrasaction == "raise":
            raise ValueError(
                "dict contains fields not in fieldnames: "
                + ", ".join(repr(key) for key in extras)
            )
        values = [
            sanitize_cell(
                rowdict[key] if key in rowdict else self.restval,
                mode=self.mode,
                preserve_numbers=self.preserve_numbers,
            )
            for key in self._fieldnames
        ]
        return self._writer.writerow(values)

    def writerows(self, rowdicts: Iterable[Mapping[str, Any]]) -> None:
        for rowdict in rowdicts:
            self.writerow(rowdict)


def dumps_safe_csv(
    rows: Iterable[Sequence[Any]],
    *,
    header: Optional[Sequence[Any]] = None,
    delimiter: str = ",",
    quotechar: str = '"',
    lineterminator: str = "\r\n",
    quoting: int = csv.QUOTE_MINIMAL,
    mode: str = "prefix",
    preserve_numbers: bool = True,
) -> str:
    """Serialize row sequences to a protected CSV string."""
    _check_mode(mode)
    buffer = io.StringIO(newline="")
    writer = SafeCsvWriter(
        buffer,
        mode=mode,
        preserve_numbers=preserve_numbers,
        delimiter=delimiter,
        quotechar=quotechar,
        lineterminator=lineterminator,
        quoting=quoting,
    )
    if header is not None:
        writer.writerow([sanitize_header(name, mode=mode) for name in header])
    writer.writerows(rows)
    return buffer.getvalue()


def dumps_safe_csv_dicts(
    rows: Iterable[Mapping[str, Any]],
    fieldnames: Sequence[str],
    *,
    write_header: bool = True,
    delimiter: str = ",",
    quotechar: str = '"',
    lineterminator: str = "\r\n",
    quoting: int = csv.QUOTE_MINIMAL,
    mode: str = "prefix",
    preserve_numbers: bool = True,
    restval: Any = "",
    extrasaction: str = "raise",
) -> str:
    """Serialize mappings to a protected CSV string."""
    _check_mode(mode)
    buffer = io.StringIO(newline="")
    writer = SafeDictWriter(
        buffer,
        fieldnames,
        mode=mode,
        preserve_numbers=preserve_numbers,
        restval=restval,
        extrasaction=extrasaction,
        delimiter=delimiter,
        quotechar=quotechar,
        lineterminator=lineterminator,
        quoting=quoting,
    )
    if write_header:
        writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()
