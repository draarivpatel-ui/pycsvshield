"""Pure, dependency free cell sanitization for CWE-1236.

Spreadsheet programs treat several leading characters as the start of a
formula, a legacy DDE command, or a remote data reference. When untrusted
values are exported to CSV or TSV, a value such as ``=1+1`` or
``=cmd|' /C calc'!A0`` executes when the file is opened.

This module neutralizes those values without touching the filesystem. All
helpers are deterministic and safe to call from request handlers.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, List, Optional, Tuple

from .errors import CsvShieldError, CsvShieldHeaderError

__all__ = [
    "HIDDEN_CHARS",
    "SANITIZE_MODES",
    "TRIGGERS",
    "CellAnalysis",
    "analyze_cell",
    "detect_trigger",
    "header_has_control_chars",
    "is_dangerous",
    "is_forbidden_header",
    "sanitize_cell",
    "sanitize_header",
    "sanitize_row",
    "sanitize_rows",
]

SANITIZE_MODES: Tuple[str, ...] = ("prefix", "reject", "strip")

#: Characters that a spreadsheet may interpret as the start of executable
#: cell content. Tab, carriage return and line feed are included because they
#: can hide or reposition a payload in front of a formula.
TRIGGERS: Tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r", "\n", "|")

_TRIGGER_SET = frozenset(TRIGGERS)
_LINE_BREAK_RE = re.compile(r"\r\n|\n|\r|\v|\f|\u0085|\u2028|\u2029")
_NUMBER_RE = re.compile(r"-?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?\Z")
_DUNDER_RE = re.compile(r"__[A-Za-z0-9_]+__")

#: Invisible fillers that are not Unicode "Cf" format characters but still
#: render as nothing in common spreadsheet and terminal stacks. They are
#: listed explicitly because :func:`str.isspace` does not classify them as
#: whitespace either.
_IGNORABLE_FILLERS = frozenset(
    (
        "\u034f",  # combining grapheme joiner
        "\u115f",  # hangul choseong filler
        "\u1160",  # hangul jungseong filler
        "\u17b4",  # khmer vowel inherent aq
        "\u17b5",  # khmer vowel inherent aa
        "\u180b",  # mongolian free variation selector one
        "\u180c",  # mongolian free variation selector two
        "\u180d",  # mongolian free variation selector three
        "\u180f",  # mongolian free variation selector four
        "\u2065",  # unassigned, used as an invisible filler
        "\u3164",  # hangul filler
        "\uffa0",  # halfwidth hangul filler
    )
)

#: Invisible format and separator characters that can be used to hide a
#: trigger from naive ``startswith`` checks.
HIDDEN_CHARS = frozenset(
    (
        "\ufeff",  # byte order mark
        "\u200b",  # zero width space
        "\u200c",  # zero width non joiner
        "\u200d",  # zero width joiner
        "\u200e",  # left to right mark
        "\u200f",  # right to left mark
        "\u202a",  # left to right embedding
        "\u202b",  # right to left embedding
        "\u202c",  # pop directional formatting
        "\u202d",  # left to right override
        "\u202e",  # right to left override
        "\u2060",  # word joiner
        "\u2061",  # function application
        "\u2062",  # invisible times
        "\u2063",  # invisible separator
        "\u2064",  # invisible plus
        "\u2066",  # left to right isolate
        "\u2067",  # right to left isolate
        "\u2068",  # first strong isolate
        "\u2069",  # pop directional isolate
        "\u180e",  # mongolian vowel separator
        "\u00ad",  # soft hyphen
        "\u061c",  # arabic letter mark
    )
)

#: Header names that enable prototype pollution or object graph escapes in
#: downstream JavaScript, YAML, or template consumers.
FORBIDDEN_HEADERS = frozenset(
    (
        "__proto__",
        "__class__",
        "__dict__",
        "__globals__",
        "__builtins__",
        "__init__",
        "__mro__",
        "__subclasses__",
        "__getattribute__",
        "constructor",
        "prototype",
    )
)


@dataclass(frozen=True)
class CellAnalysis:
    """Result of inspecting one cell value.

    ``kind`` is one of ``"safe"``, ``"number"``, ``"text"``, ``"formula"``,
    ``"smuggling"`` or ``"compat"``. ``position`` is the character offset of
    the first trigger in the original string, or ``-1`` when no trigger was
    found. A ``"compat"`` analysis comes from a Unicode compatibility fold,
    so its position cannot be mapped back to the original string and is
    always ``-1``.
    """

    dangerous: bool
    trigger: Optional[str] = None
    position: int = -1
    kind: str = "safe"


def _coerce_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "True" if value else "False"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    return str(value)


def _is_hidden(ch: str) -> bool:
    """Return true for characters that render as nothing or as a space.

    Every Unicode ``Cf`` format character counts as hidden, in addition to
    the named ``HIDDEN_CHARS``, the default ignorable fillers and the
    variation selector and tag ranges. Spreadsheet importers and terminal
    renderers routinely drop these characters, which turns them into a way
    to place a trigger behind a prefix that a naive ``startswith`` misses.
    """
    code = ord(ch)
    if ch in HIDDEN_CHARS or ch in _IGNORABLE_FILLERS:
        return True
    if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
        return True
    if 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF:
        return True
    # Lone surrogates cannot be encoded as UTF-8. Exporters replace or drop
    # them, so they must not be trusted as a visible prefix either.
    category = unicodedata.category(ch)
    return category == "Cf" or category == "Cs"


def _first_significant(text: str, start: int) -> int:
    """Return the index of the first visible character at or after start."""
    index = start
    length = len(text)
    while index < length:
        ch = text[index]
        if ch.isspace() or _is_hidden(ch) or ch == '"':
            index += 1
            continue
        return index
    return -1


def _scan_text(text: str) -> CellAnalysis:
    first = _first_significant(text, 0)
    if first >= 0 and text[first] in _TRIGGER_SET:
        return CellAnalysis(True, text[first], first, "formula")

    for match in _LINE_BREAK_RE.finditer(text):
        line_start = match.end()
        if line_start >= len(text):
            continue
        position = _first_significant(text, line_start)
        if position >= 0 and text[position] in _TRIGGER_SET:
            return CellAnalysis(True, text[position], position, "smuggling")
    return CellAnalysis(False, None, -1, "safe")


def _compat_analysis(text: str, preserve_numbers: bool) -> Optional[CellAnalysis]:
    """Detect triggers that only appear after a Unicode compatibility fold.

    Fullwidth, small form and other compatibility variants of ``=``, ``+``,
    ``-``, ``@`` and ``|`` are not ASCII triggers, but some spreadsheet
    stacks and import pipelines normalize them before evaluating a cell.
    The fold is used for detection only, so the original text is preserved
    when the caller neutralizes it.
    """
    if text.isascii():
        return None
    folded = unicodedata.normalize("NFKC", text)
    if folded == text:
        return None
    if preserve_numbers and _NUMBER_RE.fullmatch(folded):
        return None
    analysis = _scan_text(folded)
    if not analysis.dangerous:
        return None
    return CellAnalysis(True, analysis.trigger, -1, "compat")


def _is_number_at(text: str, start: int) -> bool:
    """Return true when text[start:] is a genuine finite number."""
    return _NUMBER_RE.match(text, start) is not None


def analyze_cell(value: Any, *, preserve_numbers: bool = True) -> CellAnalysis:
    """Classify a value without modifying it.

    A safe finite negative number such as ``-42.50`` is reported as
    ``kind="number"`` when ``preserve_numbers`` is true. Values that merely
    start with a minus sign, such as ``-1+1`` or ``-0x1``, are still
    reported as dangerous. Values whose trigger is only visible after an
    NFKC fold, such as a fullwidth equals sign, are reported as
    ``kind="compat"``.
    """
    text = _coerce_text(value)
    if not text:
        return CellAnalysis(False, None, -1, "safe")
    if text.startswith("'"):
        return CellAnalysis(False, None, -1, "text")
    if preserve_numbers and _NUMBER_RE.fullmatch(text):
        return CellAnalysis(False, None, -1, "number")
    analysis = _scan_text(text)
    if analysis.dangerous:
        return analysis
    compat = _compat_analysis(text, preserve_numbers)
    if compat is not None:
        return compat
    return analysis


def is_dangerous(value: Any, *, preserve_numbers: bool = True) -> bool:
    """Return true when the value would be executed as formula content."""
    return analyze_cell(value, preserve_numbers=preserve_numbers).dangerous


def detect_trigger(value: Any, *, preserve_numbers: bool = True) -> Optional[str]:
    """Return the first dangerous trigger character, or None."""
    return analyze_cell(value, preserve_numbers=preserve_numbers).trigger


def sanitize_cell(
    value: Any,
    *,
    mode: str = "prefix",
    preserve_numbers: bool = True,
) -> str:
    """Return a cell value that spreadsheet software treats as text.

    ``mode="prefix"`` prepends a single apostrophe, the portable text
    marker understood by Excel, Google Sheets, LibreOffice Calc and most
    CSV importers. The original text is preserved byte for byte after the
    marker, and the function is idempotent.

    ``mode="reject"`` raises :class:`CsvShieldError` instead of rewriting.

    ``mode="strip"`` removes the leading invisible prefix and the trigger
    character itself. It is destructive and intended only for callers that
    prefer rewriting over the apostrophe marker. Cells whose payload hides
    after an embedded line break, and cells whose trigger only exists as a
    Unicode compatibility variant, fall back to ``prefix`` because the
    character to remove cannot be identified safely.

    ``preserve_numbers=True`` leaves genuine finite numbers such as
    ``-42.50`` untouched. ``+42`` is never treated as a number because the
    plus sign is itself a trigger in spreadsheet formula entry.
    """
    if mode not in SANITIZE_MODES:
        raise ValueError(
            "mode must be one of %s, got %r" % (", ".join(SANITIZE_MODES), mode)
        )

    text = _coerce_text(value)
    analysis = analyze_cell(text, preserve_numbers=preserve_numbers)
    if not analysis.dangerous:
        return text

    if mode == "prefix":
        return "'" + text
    if mode == "reject":
        if analysis.position < 0:
            raise CsvShieldError(
                "unsafe cell: compatibility trigger %r (%s)"
                % (analysis.trigger, analysis.kind)
            )
        raise CsvShieldError(
            "unsafe cell: trigger %r at offset %d (%s)"
            % (analysis.trigger, analysis.position, analysis.kind)
        )

    # Strip mode walks forward with an index instead of slicing the
    # remaining text on every iteration. Slicing would copy the whole tail
    # each time and turn a long run of leading triggers into quadratic work.
    if analysis.kind in ("smuggling", "compat") or analysis.position < 0:
        return "'" + text
    index = analysis.position + 1
    while True:
        if preserve_numbers and _is_number_at(text, index):
            return text[index:]
        first = _first_significant(text, index)
        if first < 0:
            return text[index:]
        if text[first] in _TRIGGER_SET:
            index = first + 1
            continue
        for match in _LINE_BREAK_RE.finditer(text, index):
            position = _first_significant(text, match.end())
            if position >= 0 and text[position] in _TRIGGER_SET:
                return "'" + text[index:]
        # Stripping can expose a trigger that only exists after Unicode
        # normalization, for example "=" followed by a fullwidth equals
        # sign. Re-analyze the remainder once and fall back to the
        # apostrophe marker when it is still dangerous.
        remainder = text[index:]
        if analyze_cell(remainder, preserve_numbers=preserve_numbers).dangerous:
            return "'" + remainder
        return remainder


def sanitize_row(
    row: Iterable[Any],
    *,
    mode: str = "prefix",
    preserve_numbers: bool = True,
) -> List[str]:
    """Sanitize every cell of a row and return a new list."""
    return [
        sanitize_cell(value, mode=mode, preserve_numbers=preserve_numbers)
        for value in row
    ]


def sanitize_rows(
    rows: Iterable[Iterable[Any]],
    *,
    mode: str = "prefix",
    preserve_numbers: bool = True,
) -> Iterator[List[str]]:
    """Yield sanitized rows lazily."""
    for row in rows:
        yield sanitize_row(row, mode=mode, preserve_numbers=preserve_numbers)


def _normalize_header(name: Any) -> str:
    text = _coerce_text(name)
    kept = []
    for ch in text:
        if ch.isspace() or _is_hidden(ch) or ch == '"':
            continue
        kept.append(ch)
    return "".join(kept).lower()


def _header_head(normalized: str) -> str:
    """Return the first path segment of a normalized header name."""
    cut = len(normalized)
    for separator in (".", "["):
        index = normalized.find(separator)
        if index != -1:
            cut = min(cut, index)
    return normalized[:cut]


def is_forbidden_header(name: Any) -> bool:
    """Return true for prototype pollution or object graph header names.

    Comparison ignores case, whitespace, zero width characters and BOM, so
    ``" __pro\\u200bto__ "`` is still rejected. Path forms whose first
    segment is a forbidden name, such as ``__proto__.x`` or
    ``constructor.prototype``, are rejected as well, because export and
    template pipelines commonly interpret a header as a property path.
    """
    normalized = _normalize_header(name)
    if not normalized:
        return False
    if normalized in FORBIDDEN_HEADERS:
        return True
    head = _header_head(normalized)
    if head != normalized and head in FORBIDDEN_HEADERS:
        return True
    return _DUNDER_RE.fullmatch(normalized) is not None


def header_has_control_chars(name: Any) -> bool:
    """Return true when a header contains control or invisible characters."""
    text = _coerce_text(name)
    for ch in text:
        if _is_hidden(ch):
            return True
    return False


def sanitize_header(name: Any, *, mode: str = "prefix") -> str:
    """Clean and protect a header name.

    Control, BOM and zero width characters are removed, forbidden object
    graph names raise :class:`CsvShieldHeaderError`, and remaining formula
    triggers are neutralized. Headers never keep a numeric interpretation,
    because a header is a label and not a measurement.
    """
    text = _coerce_text(name)
    if is_forbidden_header(text):
        raise CsvShieldHeaderError("forbidden header name: %r" % text)

    cleaned = "".join(ch for ch in text if not _is_hidden(ch))
    if is_forbidden_header(cleaned):
        raise CsvShieldHeaderError("forbidden header name: %r" % text)
    return sanitize_cell(cleaned, mode=mode, preserve_numbers=False)
