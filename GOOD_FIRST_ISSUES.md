# Good first issues

Fifteen scoped tasks for new contributors. Each one is intentionally small,
uses only the standard library in the package itself, and has objective
acceptance criteria. Open an issue that names the task before starting so
work is not duplicated.

## How to claim a task

1. Read [CONTRIBUTING.md](CONTRIBUTING.md).
2. Open an issue titled `Good first issue: <task name>`.
3. State the files you expect to touch.
4. Send a pull request that references the issue.

Framework examples live under `examples/` and are not imported by the
package. Optional third party imports are allowed only in those example
files and only inside functions or guarded try blocks, never in
`src/pycsvshield`.

## 1. FastAPI streaming export example

- Goal: add `examples/fastapi_export.py` with a `StreamingResponse` that
  writes rows through `SafeCsvWriter`.
- Acceptance: a test in `tests/test_examples.py` renders the generator to a
  string and asserts a formula cell is prefixed, and that the response media
  type is `text/csv`.
- Notes: do not import FastAPI at module import time. Guard the import and
  skip the test when it is unavailable.

## 2. Django admin export action

- Goal: add `examples/django_admin_export.py` with an admin action that
  downloads selected objects as safe CSV.
- Acceptance: the action uses `SafeDictWriter` with an explicit field list,
  and a unit test exercises the row building function without Django.
- Notes: split the framework free row builder from the admin glue.

## 3. Flask download helper

- Goal: add `examples/flask_export.py` with a route returning a CSV
  attachment built by `dumps_safe_csv`.
- Acceptance: the example sets `Content-Disposition` with `attachment`, and
  the test asserts the body starts with the sanitized header row.
- Notes: no filesystem temporary file.

## 4. pandas DataFrame sanitizer

- Goal: add `examples/pandas_export.py` with a `shield_frame` helper that
  sanitizes columns and values.
- Acceptance: a test using a minimal fake frame object, or pandas when
  installed, proves that `=1+1` becomes `'=1+1` and `-42.5` stays numeric.
- Notes: keep the helper generic over objects that support `.copy`,
  `.columns`, and item assignment.

## 5. Polars DataFrame sanitizer

- Goal: add `examples/polars_export.py` for Polars users with the same
  guarantees as the pandas helper.
- Acceptance: the example documents that Polars writes CSV without formula
  protection, and a guarded test checks one dangerous and one safe cell.
- Notes: do not add Polars to package dependencies.

## 6. SQLAlchemy result export

- Goal: add `examples/sqlalchemy_export.py` that iterates a result set and
  writes safe CSV through `SafeDictWriter`.
- Acceptance: a test uses plain dictionaries shaped like SQLAlchemy rows and
  asserts that a database value starting with `=` is neutralized.
- Notes: demonstrate streaming by batches instead of loading the whole
  result.

## 7. aiohttp streaming response

- Goal: add `examples/aiohttp_export.py` with an async generator that yields
  sanitized CSV chunks.
- Acceptance: the example sets the correct content type and a test confirms
  the first chunk contains the protected header.
- Notes: sanitize per row before serialization, not after joining chunks.

## 8. Starlette response helper

- Goal: add `examples/starlette_export.py` returning a `Response` built from
  `dumps_safe_csv`.
- Acceptance: a test asserts the body and that the example does not import
  Starlette when the module is imported without it installed.
- Notes: show both inline and streaming variants if the streaming variant
  stays under 40 lines.

## 9. Streamlit download button

- Goal: add `examples/streamlit_download.py` that offers a safe CSV download.
- Acceptance: the example uses `st.download_button` with bytes encoded from
  `dumps_safe_csv`, and a test asserts the encoding is UTF-8 with no BOM.
- Notes: explain why the default BOM behavior of some exporters is avoided.

## 10. Click and Typer file output guard

- Goal: add `examples/click_export.py` and `examples/typer_export.py` that
  write a protected CSV to a path supplied on the command line.
- Acceptance: commands are tested through their framework test runners when
  installed, or through a plain function test otherwise.
- Notes: open the destination with `newline=""` and `encoding="utf-8"`.

## 11. Airflow export task

- Goal: add `examples/airflow_export.py` with a Python callable that writes
  a protected CSV artifact.
- Acceptance: the callable is importable without Airflow, and a test calls
  it directly with a temporary directory.
- Notes: do not push CSV content through XCom. Write a file and pass the
  path.

## 12. Django REST Framework CSV renderer

- Goal: add `examples/drf_renderer.py` with a renderer class that uses
  `SafeCsvWriter` for list of dictionaries data.
- Acceptance: a test feeds a renderer-like object and asserts a formula
  value is prefixed, with the framework import guarded.
- Notes: document that the renderer does not validate field names beyond
  the header policy.

## 13. Jupyter display helper

- Goal: add `examples/jupyter_display.py` that renders a small table with
  all cells passed through `sanitize_cell`.
- Acceptance: a test asserts the rendered text contains the apostrophe
  marker and no raw trigger at the start of a cell.
- Notes: avoid HTML output. Use plain text so the example stays dependency
  free.

## 14. Google Sheets append example

- Goal: add `examples/google_sheets_append.py` that prepares values for an
  append request.
- Acceptance: the example sanitizes each cell with
  `preserve_numbers=True`, and a test asserts integer and float negatives
  remain numbers while an expression is prefixed.
- Notes: do not call the network in tests. Show the request body only.

## 15. TSV and pipe delimited helpers

- Goal: add `examples/tsv_export.py` for tab separated output and document
  the pipe delimiter case.
- Acceptance: tests cover `delimiter="\t"` roundtrips, embedded tabs, and a
  `|` trigger at the start of a cell.
- Notes: keep the pipe example as documentation unless a helper adds real
  value. Do not add a delimiter registry.

## Stretch task: property based tests

- Goal: add a deterministic randomized test that generates strings from a
  fixed seed and asserts every output of `sanitize_cell` is safe under
  `is_dangerous`, except for values already starting with an apostrophe.
- Acceptance: the test uses `random.Random(0)` and no external property
  testing library, and runs in under one second.
- Notes: this is not a good first issue. It is listed for a contributor who
  has already landed one of the tasks above.
