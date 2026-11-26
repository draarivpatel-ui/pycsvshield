"""Command line interface: ``python -m pycsvshield inspect FILE``."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from .audit import (
    DEFAULT_MAX_CELL_BYTES,
    DEFAULT_MAX_COLS,
    DEFAULT_MAX_ROWS,
    DEFAULT_MAX_TOTAL_BYTES,
    CsvShieldReport,
    inspect_csv,
)
from .errors import CsvShieldError, CsvShieldLimitError

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

__all__ = ["EXIT_CLEAN", "EXIT_ERROR", "EXIT_FINDINGS", "main"]


def _delimiter(value: str) -> str:
    if value == "\\t" or value.lower() == "tab":
        return "\t"
    if len(value) != 1:
        raise argparse.ArgumentTypeError(
            "delimiter must be one character, or the word tab"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pycsvshield",
        description="Audit CSV and TSV exports for CWE-1236 formula injection.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="pycsvshield " + __version__,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect_parser = subparsers.add_parser(
        "inspect",
        help="scan a file and report dangerous cells and headers",
        description=(
            "Scan a CSV or TSV file. Exit code 0 means clean, 1 means at "
            "least one finding, and 2 means the input could not be audited."
        ),
    )
    inspect_parser.add_argument("file", help="path to the file, or - for stdin")
    inspect_parser.add_argument(
        "--delimiter",
        type=_delimiter,
        default=",",
        help="field delimiter, for example ',' or '\\\\t' (default: ,)",
    )
    inspect_parser.add_argument(
        "--no-header",
        action="store_true",
        help="treat the first row as data instead of header names",
    )
    inspect_parser.add_argument(
        "--max-rows",
        type=int,
        default=DEFAULT_MAX_ROWS,
        help="maximum rows to parse including the header (default: %d)"
        % DEFAULT_MAX_ROWS,
    )
    inspect_parser.add_argument(
        "--max-cols",
        type=int,
        default=DEFAULT_MAX_COLS,
        help="maximum columns per row (default: %d)" % DEFAULT_MAX_COLS,
    )
    inspect_parser.add_argument(
        "--max-cell-bytes",
        type=int,
        default=DEFAULT_MAX_CELL_BYTES,
        help="maximum UTF-8 bytes per cell (default: %d)" % DEFAULT_MAX_CELL_BYTES,
    )
    inspect_parser.add_argument(
        "--max-total-bytes",
        type=int,
        default=DEFAULT_MAX_TOTAL_BYTES,
        help="maximum UTF-8 bytes for the whole input (default: %d)"
        % DEFAULT_MAX_TOTAL_BYTES,
    )
    inspect_parser.add_argument(
        "--json",
        action="store_true",
        help="emit a machine readable JSON report",
    )
    return parser


def _read_input(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        return handle.read()


def _print_human(report: CsvShieldReport) -> None:
    if report.clean:
        print(
            "OK: no findings (rows=%d, columns=%d)"
            % (report.row_count, report.column_count)
        )
        return
    print(
        "FAIL: %d finding(s) (rows=%d, columns=%d)"
        % (report.finding_count, report.row_count, report.column_count)
    )
    for finding in report.findings:
        trigger = "-" if finding.trigger is None else repr(finding.trigger)
        print(
            "  row %d, column %d: %s (trigger=%s) preview=%s"
            % (
                finding.row,
                finding.column,
                finding.kind,
                trigger,
                '"' + finding.preview + '"',
            )
        )


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "inspect":  # pragma: no cover - argparse enforces this
        parser.error("unknown command")

    try:
        text = _read_input(args.file)
        report = inspect_csv(
            text,
            max_rows=args.max_rows,
            max_cols=args.max_cols,
            max_cell_bytes=args.max_cell_bytes,
            max_total_bytes=args.max_total_bytes,
            has_header=not args.no_header,
            delimiter=args.delimiter,
        )
    except UnicodeDecodeError as exc:
        print("pycsvshield: error: input is not valid UTF-8: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except CsvShieldLimitError as exc:
        print("pycsvshield: error: resource limit exceeded: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except CsvShieldError as exc:
        print("pycsvshield: error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except ValueError as exc:
        print("pycsvshield: error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except OSError as exc:
        print("pycsvshield: error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        _print_human(report)
    return EXIT_CLEAN if report.clean else EXIT_FINDINGS
