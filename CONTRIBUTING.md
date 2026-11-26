# Contributing to pycsvshield

Thanks for helping make spreadsheet exports safer. This project is small on
purpose and every change is reviewed against the same bar.

## Ground rules

- Zero runtime dependencies. Only the Python standard library may be
  imported by `src/pycsvshield`.
- No file, network, environment, or clock access at import time.
- Every behavior change needs a deterministic test. No network access in the
  test suite.
- No personal data in tests. Use `alice`, `bob`, `example.test`, and synthetic
  payloads.
- Keep public messages free of typographic dashes.
- Do not weaken a check to make a test pass. Explain the threat model change
  in the pull request.

## Development setup

Python 3.9 or newer is required. The suite runs without installing anything:

```console
cd pycsvshield
PYTHONPATH=src python3 -m unittest discover -s tests
```

To exercise the installed package and console script:

```console
python3 -m pip install .
python3 -m pycsvshield inspect tests/data/example.csv
```

There is no build step, formatter requirement, or generated code.

## What a good change looks like

1. A failing test that demonstrates the problem.
2. The smallest code change that fixes it.
3. A short note in the README or `SECURITY.md` if the public behavior,
   guarantees, or limits change.
4. No unrelated refactoring in the same pull request.

For a bypass, include the payload as a string literal using escape sequences
for invisible characters, not as raw invisible bytes. Reviewers must be able
to read the test in a terminal.

Example:

```python
def test_zero_width_prefix_before_equals(self):
    payload = "\u200b=1+1"
    self.assertEqual(sanitize_cell(payload), "'" + payload)
```

## Adding a trigger character

A new trigger is a security sensitive change. Before proposing one, add:

- A test that the trigger is detected at the start of a cell
- A test that the trigger is detected after every hidden prefix class
- A test that the trigger is detected at the start of an embedded line
- A test that the trigger inside ordinary text is not treated as dangerous
- A documentation row in the README table

Triggers that overlap with number syntax need explicit safe and unsafe tests.
The minus sign is the existing example.

## Adding a header rule

Header rules belong in `FORBIDDEN_HEADERS` or the dunder pattern in
`sanitizer.py`. Every rule needs tests for exact match, mixed case,
surrounding whitespace, BOM insertion, and zero width insertion. Do not add
generic words that are common in real schemas.

## Test count policy

The README states the exact number of `unittest` test methods. If you add or
remove tests, update that number in the same pull request. Run:

```console
PYTHONPATH=src python3 -m unittest discover -s tests
```

and use the final `Ran N tests` line.

## Review checklist

- The change has a test that fails without it
- The new test uses escapes, not raw invisible characters
- Public exceptions derive from `CsvShieldError`
- No new runtime import outside the standard library
- No new implicit I/O
- Limits are checked before expensive work where possible
- Documentation still matches the code
- The full suite passes on the oldest supported Python if the change uses
  newer syntax

## Commit and pull request style

- One logical change per pull request
- Present tense summary line, 72 characters or fewer
- Body explains the threat, the fix, and the tests
- Link the issue when one exists

Do not include generated caches, virtual environments, or build output.

## Reporting security issues

Do not open a public pull request or issue for a bypass. Follow
[SECURITY.md](SECURITY.md).

## Code of conduct

Be direct, be kind, and assume good faith. Harassment, personal attacks, and
disclosure of private information are not acceptable and will lead to removal
from the project spaces.
