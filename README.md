# pycsvshield

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/pycsvshield/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/pycsvshield)

Zero dependency protection against CSV and TSV formula injection
(CWE-1236) for Python 3.9 and newer.

`pycsvshield` neutralizes spreadsheet payloads before they reach a file,
validates export headers, and audits existing exports for dangerous cells.
It uses only the Python standard library and makes no network, filesystem,
or environment access unless you explicitly call the command line inspector
on a path.

- 352 deterministic unit tests, all passing with the standard library runner
- Zero runtime dependencies
- Python 3.9, 3.10, 3.11, 3.12 and 3.13
- Typed package with `py.typed`
- Safe wrappers for `csv.writer` and `csv.DictWriter`
- Bounded inspector for untrusted CSV and TSV input

## Why this exists

A spreadsheet executes a cell as a formula or a legacy DDE command when the
cell starts with a trigger character. A CSV export that contains a user
controlled value such as `=1+1`, `@SUM(A1)`, or
`=cmd|' /C calc'!A0` becomes executable content the moment a person opens it
in Excel, Google Sheets, or LibreOffice Calc.

CWE-1236 is the common weakness enumeration entry for this class. The
portable mitigation is to make the cell unambiguously textual. The most
widely understood marker is a leading apostrophe, which
`pycsvshield.sanitize_cell` adds by default while preserving the original
value after it.

## Install

```console
pip install pycsvshield
```

The package has no dependencies outside the Python standard library and no
import time side effects.

## Quick start

```python
import pycsvshield

pycsvshield.sanitize_cell("=1+1")
# "'=1+1"

pycsvshield.sanitize_cell("-42.50")
# "-42.50"    a genuine finite number stays a number

pycsvshield.sanitize_cell("-1+1")
# "'-1+1"     a minus sign followed by an expression is a formula

pycsvshield.sanitize_cell("\ufeff=cmd|' /C calc'!A0")
# "'\ufeff=cmd|' /C calc'!A0"    a BOM before the trigger is not a bypass

pycsvshield.sanitize_cell("ok\r\n=1+1")
# "'ok\r\n=1+1"    an embedded line cannot smuggle a second formula

pycsvshield.sanitize_header("__proto__")
# CsvShieldHeaderError: forbidden header name: '__proto__'
```

Writing a protected file:

```python
import pycsvshield

rows = [
    ["alice", "=1+1", -42.50],
    ["bob", "ok", "-1+1"],
]

text = pycsvshield.dumps_safe_csv(rows, header=["name", "note", "balance"])
print(text)
```

```csv
name,note,balance
alice,'=1+1,-42.50
bob,ok,'-1+1
```

Writing to any file like object:

```python
import pycsvshield

with open("export.csv", "w", encoding="utf-8", newline="") as handle:
    writer = pycsvshield.SafeCsvWriter(handle)
    writer.writerow(["name", "note"])
    writer.writerow(["alice", "=1+1"])
```

`SafeCsvWriter` and `SafeDictWriter` must receive a file opened with
`newline=""`, exactly like the standard library `csv` module.

## Auditing an existing file

```console
python -m pycsvshield inspect export.csv
```

```text
FAIL: 1 finding(s) (rows=2, columns=2)
  row 2, column 2: formula_injection (trigger='=') preview="=1+1"
```

```console
python -m pycsvshield inspect export.csv --json
```

```json
{
  "clean": false,
  "column_count": 2,
  "finding_count": 1,
  "findings": [
    {
      "column": 2,
      "detail": "cell begins with a formula trigger",
      "kind": "formula_injection",
      "preview": "=1+1",
      "row": 2,
      "trigger": "="
    }
  ],
  "has_header": true,
  "row_count": 2
}
```

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | No findings |
| 1 | At least one finding |
| 2 | The input could not be audited: usage, I/O, encoding, or a resource bound |

Options:

| Option | Default | Description |
| --- | --- | --- |
| `--delimiter` | `,` | Single character, or `\t` or `tab` |
| `--no-header` | off | Treat the first row as data |
| `--max-rows` | 10000 | Maximum parsed rows, including the header |
| `--max-cols` | 1000 | Maximum fields in one row |
| `--max-cell-bytes` | 65536 | Maximum UTF-8 bytes in one cell |
| `--max-total-bytes` | 8388608 | Maximum UTF-8 bytes for the whole input |
| `--json` | off | Machine readable report |

Use `-` as the file name to read from standard input.

## What is neutralized

`pycsvshield` treats these characters as formula triggers when they are the
first visible character of a cell or of any embedded line:

| Trigger | Example | Notes |
| --- | --- | --- |
| `=` | `=1+1` | Formula |
| `+` | `+1+1` | Formula entry shortcut |
| `-` | `-1+1` | Formula entry shortcut; genuine numbers are preserved |
| `@` | `@SUM(A1)` | Function entry shortcut |
| `\t` | `\t=cmd` | Tab can precede or hide a payload |
| `\r` | `\r=cmd` | Carriage return can create a new logical line |
| `\n` | `\n=cmd` | Line feed can create a new logical line |
| `|` | `|cmd` | Legacy DDE pipe |

The following characters are skipped while finding the first visible
character, so they cannot hide a trigger:

- Unicode whitespace, including space, tab, line breaks, no break space and
  typographic spaces
- Byte order mark `U+FEFF`
- Zero width space, non joiner, joiner, left to right mark, right to left
  mark, word joiner, invisible operators, directional isolates
- Bidirectional embedding and override controls
- Mongolian vowel separator, soft hyphen, Arabic letter mark
- C0 controls, DEL, and C1 controls
- A leading double quote, for callers that pass raw quoted text

Embedded line breaks are inspected separately. A value such as
`"ok\r\n=CMD|' /C calc'!A0"` is one benign looking line followed by a
payload, and it is neutralized as a whole.

## Numbers versus formulas

A minus sign is both a formula trigger and the sign of a negative number.
`sanitize_cell` preserves a genuine finite number and rejects everything
else that starts with a minus sign.

| Value | Result | Reason |
| --- | --- | --- |
| `-42.50` | unchanged | Finite decimal number |
| `-42` | unchanged | Finite integer |
| `-.5` | unchanged | Finite number without a leading zero |
| `-1e-3` | unchanged | Scientific notation |
| `-1+1` | `'-1+1` | Contains an operator |
| `-@SUM(A1)` | `'-@SUM(A1)` | Function after the sign |
| `-(1)` | `'-(1)` | Parentheses make an expression |
| `-0x1` | `'-0x1` | Hexadecimal literal |
| `- 42` | `'- 42` | Space between sign and number |
| `-1,000` | `'-1,000` | Grouping separator |
| `--42` | `'--42` | Double sign |
| `+42` | `'+42` | Plus is always a trigger |

Set `preserve_numbers=False` to force every numeric looking string,
including `-42.50`, to text.

A string that starts with whitespace and then a minus sign is not treated
as a number, because spreadsheet import behavior around leading whitespace
is not consistent. It is neutralized conservatively.

## Modes

```python
pycsvshield.sanitize_cell(value, mode="prefix")  # default
pycsvshield.sanitize_cell(value, mode="reject")
pycsvshield.sanitize_cell(value, mode="strip")
```

| Mode | Behavior |
| --- | --- |
| `prefix` | Prepend one apostrophe. Original content is preserved and the call is idempotent. |
| `reject` | Raise `CsvShieldError` with the trigger and character offset. |
| `strip` | Remove the hidden prefix and the trigger character itself. Destructive. Embedded line payloads fall back to `prefix`. |

## Header policy

Headers are data too. A CSV header such as `=cmd` can execute, and a header
such as `__proto__` can poison downstream JavaScript, YAML, or template
consumers.

`sanitize_header`:

- Raises `CsvShieldHeaderError` for `__proto__`, `__class__`, other dunder
  names, `constructor`, and `prototype`, including case, whitespace, BOM and
  zero width obfuscation
- Removes control, BOM and zero width characters from the visible name
- Neutralizes formula triggers
- Forces numeric looking labels to text

`SafeDictWriter` validates every field name when it is created, so a
forbidden header fails before any bytes are written. `inspect_csv` reports
header attacks as `header_attack` and control character headers as
`header_control`.

## Resource bounds

`inspect_csv` is designed for untrusted uploads. Every bound is explicit
and checked before or during parsing:

```python
import pycsvshield

report = pycsvshield.inspect_csv(
    text,
    max_rows=5000,
    max_cols=64,
    max_cell_bytes=8192,
    max_total_bytes=2_000_000,
    has_header=True,
    delimiter=",",
)
```

Exceeding a bound raises `CsvShieldLimitError`, a subclass of
`CsvShieldError` and `ValueError`. Malformed quoting raises `CsvShieldError`
with the line number. Findings are sorted by row, column and kind, so the
same input always produces the same report.

The limits protect the parser and downstream storage. They do not make it
safe to load an arbitrarily large file into memory before calling
`inspect_csv`; apply your own upload size limit at the framework boundary.

## Integration examples

The integrations below are optional. The library itself never imports a web
framework, pandas, or any other third party package.

### FastAPI

```python
from fastapi import FastAPI
from fastapi.responses import Response

import pycsvshield

app = FastAPI()


@app.get("/export.csv")
def export() -> Response:
    rows = [["alice", "=1+1"], ["bob", "ok"]]
    body = pycsvshield.dumps_safe_csv(rows, header=["name", "note"])
    return Response(
        content=body,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="export.csv"'},
    )
```

For large exports, pass a file like object to `SafeCsvWriter` inside a
`StreamingResponse` and sanitize each row as it is produced.

### Django

```python
import csv

from django.http import HttpResponse

import pycsvshield


def export(request):
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="export.csv"'
    writer = pycsvshield.SafeCsvWriter(response)
    writer.writerow(["name", "note"])
    writer.writerow(["alice", "=1+1"])
    return response
```

`SafeDictWriter` works the same way with a list of field names.

### Flask

```python
import io

from flask import Flask, Response

import pycsvshield

app = Flask(__name__)


@app.route("/export.csv")
def export():
    buffer = io.StringIO(newline="")
    writer = pycsvshield.SafeCsvWriter(buffer)
    writer.writerow(["name", "note"])
    writer.writerow(["alice", "=1+1"])
    return Response(buffer.getvalue(), mimetype="text/csv")
```

### pandas

```python
import pycsvshield


def shield_frame(frame):
    safe = frame.copy()
    safe.columns = [pycsvshield.sanitize_header(name) for name in safe.columns]
    for column in safe.columns:
        safe[column] = safe[column].map(
            lambda value: pycsvshield.sanitize_cell(value)
        )
    return safe


shield_frame(frame).to_csv("export.csv", index=False)
```

`DataFrame.to_csv` does not add formula protection on its own. Sanitize
the frame first, or serialize with `dumps_safe_csv` for a single code path
with explicit quoting and line terminator control.

### Existing audit hook

```python
import pycsvshield

report = pycsvshield.inspect_csv(uploaded_text)
if not report.clean:
    for finding in report.findings:
        log.warning(
            "unsafe csv cell row=%d column=%d kind=%s",
            finding.row,
            finding.column,
            finding.kind,
        )
    raise ValueError("unsafe spreadsheet content")
```

## API summary

| Name | Purpose |
| --- | --- |
| `sanitize_cell(value, *, mode="prefix", preserve_numbers=True)` | Protect one cell |
| `sanitize_row(row, *, mode=..., preserve_numbers=...)` | Protect one row, returns a list |
| `sanitize_rows(rows, ...)` | Lazy generator over rows |
| `analyze_cell(value, *, preserve_numbers=True)` | Return `CellAnalysis` without rewriting |
| `is_dangerous(value, ...)` | Boolean convenience |
| `detect_trigger(value, ...)` | Return the first trigger character or None |
| `sanitize_header(name, *, mode="prefix")` | Enforce the header policy |
| `is_forbidden_header(name)` | Boolean header policy check |
| `header_has_control_chars(name)` | Detect hidden or control characters |
| `SafeCsvWriter(file, *, mode=..., preserve_numbers=..., dialect="excel", **fmtparams)` | Protected `csv.writer` |
| `SafeDictWriter(file, fieldnames, *, ...)` | Protected `csv.DictWriter` |
| `dumps_safe_csv(rows, *, header=None, ...)` | Build a protected CSV string |
| `dumps_safe_csv_dicts(rows, fieldnames, *, ...)` | Build a protected CSV string from mappings |
| `inspect_csv(text, *, max_rows=..., ...)` | Bounded audit report |
| `CsvShieldError` | Base error, subclass of `ValueError` |
| `CsvShieldLimitError` | Resource bound exceeded |
| `CsvShieldHeaderError` | Header policy violation |

All sanitizer functions are pure. Importing the package opens no files and
reads no environment variables.

## Threat model

### In scope

- User controlled values exported to CSV or TSV and opened in Excel, Google
  Sheets, LibreOffice Calc, or a compatible importer
- Formula, DDE, hyperlink, import, and web service payloads with a leading
  trigger
- Hidden prefixes built from whitespace, BOM, zero width characters,
  bidirectional controls, and control characters
- Multi line cells that place a payload after a benign first line
- Formula and prototype pollution style header names
- Parser resource exhaustion through row, column, cell, and total size
  bounds
- Confusion between safe finite negative numbers and formula expressions

### Out of scope

- Binary XLSX, XLS, ODS, and other zip or binary spreadsheet formats
- HTML, Markdown, and rich text injection
- Formula evaluation on a server, for example through a calculation engine
- Downstream systems that strip or reinterpret the leading apostrophe before
  display
- Applications that read the sanitized value back and evaluate it as code
- Memory already allocated by your framework before the text reaches this
  library
- Malicious behavior in the spreadsheet program itself

### Trust boundary

Sanitize at the boundary where data leaves your trust domain, normally at
export time. If you also ingest CSV from untrusted users, inspect on
ingestion and store the original value, then sanitize again on export.
Sanitizing at ingest only is fragile because the stored value can be reused
by a different exporter that does not know the schema.

### Residual risk

The leading apostrophe is the most portable marker, but importers differ.
Some keep the apostrophe as visible data, some hide it, and some treat a
quoted field differently from an unquoted one. `pycsvshield` is deliberately
conservative: it will prefix a benign multi line cell whose second line
starts with a trigger, because that shape is indistinguishable from an
attack without application knowledge. Review the exact output in the target
spreadsheet before a release.

Header blocking is a defense in depth measure, not schema validation. Keep
an allowlist of expected column names for high value exports.

## Security

Please do not open a public issue for a bypass. See [SECURITY.md](SECURITY.md)
for the private reporting process and the supported versions.

## Development

```console
python -m pip install .
PYTHONPATH=src python3 -m unittest discover -s tests
```

The suite is deterministic, uses no network, and runs in a few seconds. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the review checklist and
[GOOD_FIRST_ISSUES.md](GOOD_FIRST_ISSUES.md) for scoped starter tasks.

## License

MIT. See [LICENSE](LICENSE).
