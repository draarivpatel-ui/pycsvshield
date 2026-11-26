"""Regression tests for the L1347 adversarial red-team audit.

Every source file in this repository is ASCII only, so Unicode payloads are
written with escape sequences. Each test that guards a fixed bypass either
fails on the pre-fix tree or would fail if the fix were removed.
"""

import csv
import io
import os
import subprocess
import sys
import tempfile
import unittest

from pycsvshield import (
    CsvShieldError,
    CsvShieldHeaderError,
    CsvShieldLimitError,
    SafeDictWriter,
    analyze_cell,
    dumps_safe_csv,
    dumps_safe_csv_dicts,
    inspect_csv,
    sanitize_cell,
    sanitize_header,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")

#: Compatibility variants of the ASCII formula triggers. Each pair is
#: (payload, trigger exposed by the NFKC fold).
COMPAT_CASES = (
    ("\uff1d1+1", "="),      # fullwidth equals sign
    ("\uff0b1+1", "+"),      # fullwidth plus sign
    ("\uff0d1+1", "-"),      # fullwidth hyphen minus
    ("\uff20SUM(A1)", "@"),  # fullwidth commercial at
    ("\uff5ccmd", "|"),      # fullwidth vertical line
    ("\ufe66cmd", "="),      # small equals sign
    ("\ufe62cmd", "+"),      # small plus sign
    ("\ufe63cmd", "-"),      # small hyphen minus
    ("\ufe6bcmd", "@"),      # small commercial at
)

#: Characters that render as nothing but are not classified as whitespace by
#: str.isspace(), so a prefix scan must skip them explicitly.
FILLERS = (
    "\u034f",      # combining grapheme joiner
    "\u115f",      # hangul choseong filler
    "\u1160",      # hangul jungseong filler
    "\u17b4",      # khmer vowel inherent aq
    "\u17b5",      # khmer vowel inherent aa
    "\u180b",      # mongolian free variation selector one
    "\u180c",      # mongolian free variation selector two
    "\u180d",      # mongolian free variation selector three
    "\u180f",      # mongolian free variation selector four
    "\u2065",      # unassigned filler codepoint
    "\u3164",      # hangul filler
    "\uffa0",      # halfwidth hangul filler
    "\ufe00",      # variation selector one
    "\ufe0f",      # variation selector sixteen
    "\U000e0100",  # variation selector seventeen
    "\U000e0041",  # tag latin capital letter a
    "\u200b",      # zero width space
    "\u2060",      # word joiner
    "\u00ad",      # soft hyphen
    "\ufeff",      # byte order mark
    "\u202e",      # right to left override
)


def run_cli(args, input_bytes=None, timeout=60):
    env = os.environ.copy()
    env["PYTHONPATH"] = SRC
    return subprocess.run(
        [sys.executable, "-m", "pycsvshield"] + args,
        input=input_bytes,
        capture_output=True,
        cwd=ROOT,
        env=env,
        timeout=timeout,
    )


class CompatibilityVariantTests(unittest.TestCase):
    def test_every_compat_trigger_is_dangerous(self):
        for payload, trigger in COMPAT_CASES:
            with self.subTest(payload=payload):
                analysis = analyze_cell(payload)
                self.assertTrue(analysis.dangerous)
                self.assertEqual(analysis.kind, "compat")
                self.assertEqual(analysis.trigger, trigger)
                self.assertEqual(analysis.position, -1)

    def test_compat_prefix_mode_neutralizes_the_cell(self):
        for payload, _trigger in COMPAT_CASES:
            with self.subTest(payload=payload):
                out = sanitize_cell(payload)
                self.assertEqual(out, "'" + payload)
                self.assertFalse(analyze_cell(out).dangerous)
                self.assertEqual(sanitize_cell(out), out)

    def test_strip_mode_never_returns_a_dangerous_cell(self):
        payloads = [item[0] for item in COMPAT_CASES]
        payloads += ["=" + item[0] for item in COMPAT_CASES]
        payloads += ["+" + item[0] for item in COMPAT_CASES]
        payloads += ["@" + item[0] for item in COMPAT_CASES]
        for payload in payloads:
            with self.subTest(payload=payload):
                out = sanitize_cell(payload, mode="strip")
                self.assertFalse(
                    analyze_cell(out).dangerous,
                    "strip mode returned %r, which still folds to a trigger"
                    % (out,),
                )

    def test_compat_detection_can_be_disabled_for_numbers(self):
        self.assertFalse(analyze_cell("\uff0d42.50").dangerous)
        self.assertEqual(sanitize_cell("\uff0d42.50"), "\uff0d42.50")


class InvisibleFillerTests(unittest.TestCase):
    def test_filler_before_trigger_is_dangerous(self):
        for filler in FILLERS:
            payload = filler + "=1+1"
            with self.subTest(filler=hex(ord(filler))):
                analysis = analyze_cell(payload)
                self.assertTrue(analysis.dangerous)
                self.assertEqual(analysis.trigger, "=")
                self.assertEqual(analysis.position, 1)
                out = sanitize_cell(payload)
                self.assertEqual(out, "'" + payload)
                self.assertFalse(analyze_cell(out).dangerous)

    def test_filler_before_trigger_survives_strip_mode(self):
        for filler in FILLERS:
            with self.subTest(filler=hex(ord(filler))):
                out = sanitize_cell(filler + "=cmd", mode="strip")
                self.assertFalse(analyze_cell(out).dangerous)

    def test_filler_after_a_line_break_is_smuggling(self):
        for filler in FILLERS:
            payload = "ok\r" + filler + "=1+1"
            with self.subTest(filler=hex(ord(filler))):
                analysis = analyze_cell(payload)
                self.assertTrue(analysis.dangerous)
                self.assertEqual(analysis.kind, "smuggling")
                self.assertEqual(sanitize_cell(payload), "'" + payload)

    def test_fillers_are_removed_from_headers(self):
        for filler in FILLERS:
            with self.subTest(filler=hex(ord(filler))):
                self.assertEqual(sanitize_header(filler + "Name"), "Name")
                self.assertEqual(sanitize_header(filler + "=cmd"), "'=cmd")

    def test_fillers_are_preserved_inside_data_values(self):
        payload = "na" + "\u200b" + "me"
        self.assertEqual(sanitize_cell(payload), payload)
        self.assertFalse(analyze_cell(payload).dangerous)

    def test_lone_surrogate_does_not_hide_a_trigger(self):
        payload = "\ud800=1+1"
        analysis = analyze_cell(payload)
        self.assertTrue(analysis.dangerous)
        self.assertEqual(analysis.trigger, "=")
        self.assertEqual(sanitize_cell(payload), "'" + payload)


class NumericPreservationTests(unittest.TestCase):
    def test_finite_numbers_are_preserved(self):
        for value in ("-42.50", "0", "3.0e-4", "-.5"):
            with self.subTest(value=value):
                self.assertEqual(analyze_cell(value).kind, "number")
                self.assertEqual(sanitize_cell(value), value)

    def test_expression_spoofing_still_starts_with_a_trigger(self):
        for value in (
            "+1+1",
            "-2+3",
            "-1+cmd|'/C calc'!A0",
            "=1",
            "+inf",
            "-inf",
            "-0x1",
        ):
            with self.subTest(value=value):
                self.assertTrue(analyze_cell(value).dangerous)
                self.assertEqual(sanitize_cell(value), "'" + value)

    def test_nan_and_text_are_not_executable(self):
        for value in ("NaN", "nan", "inf", "Infinity"):
            with self.subTest(value=value):
                self.assertFalse(analyze_cell(value).dangerous)

    def test_float_minus_infinity_is_treated_as_a_trigger(self):
        self.assertTrue(analyze_cell(float("-inf")).dangerous)
        self.assertEqual(sanitize_cell(float("-inf")), "'-inf")


class HeaderTests(unittest.TestCase):
    def test_dict_writer_sanitizes_formula_headers(self):
        buffer = io.StringIO()
        writer = SafeDictWriter(buffer, ["=cmd|calc!", "ok"])
        writer.writeheader()
        self.assertEqual(buffer.getvalue(), "'=cmd|calc!,ok\r\n")

    def test_dumps_safe_csv_sanitizes_the_header_row(self):
        text = dumps_safe_csv([["=1+1", "ok"]], header=["=cmd|calc!"])
        self.assertEqual(text, "'=cmd|calc!\r\n'=1+1,ok\r\n")

    def test_dumps_safe_csv_dicts_sanitizes_fieldnames(self):
        text = dumps_safe_csv_dicts([], ["=cmd|calc!"])
        self.assertEqual(text, "'=cmd|calc!\r\n")

    def test_compat_header_label_is_neutralized(self):
        self.assertEqual(sanitize_header("\uff1dcmd"), "'\uff1dcmd")

    def test_object_graph_paths_are_rejected(self):
        for name in (
            "__proto__.x",
            "constructor.prototype",
            "__proto__[x]",
            "constructor[x]",
            "__pro\u200bto__.x",
        ):
            with self.subTest(name=name):
                with self.assertRaises(CsvShieldHeaderError):
                    sanitize_header(name)
                with self.assertRaises(CsvShieldHeaderError):
                    SafeDictWriter(io.StringIO(), [name])

    def test_ordinary_headers_are_kept(self):
        self.assertEqual(sanitize_header("Content-Type"), "Content-Type")
        self.assertEqual(sanitize_header("-amount"), "'-amount")


class InspectTests(unittest.TestCase):
    def test_formula_header_is_reported(self):
        report = inspect_csv("h1,=cmd|calc\na,b\n")
        self.assertEqual(report.finding_count, 1)
        kinds = {(finding.row, finding.column, finding.kind) for finding in report.findings}
        self.assertIn((1, 2, "formula_injection"), kinds)

    def test_compat_cell_is_reported_as_formula_injection(self):
        report = inspect_csv("a,b\nok,\uff1d1+1\n")
        self.assertEqual(report.finding_count, 1)
        self.assertEqual(report.findings[0].kind, "formula_injection")
        self.assertEqual(report.findings[0].trigger, "=")

    def test_filler_prefixed_cell_is_reported(self):
        report = inspect_csv("a,b\nok,\u3164=1+1\n")
        self.assertEqual(report.finding_count, 1)
        self.assertEqual(report.findings[0].trigger, "=")

    def test_quoted_cell_is_reported(self):
        report = inspect_csv('a,b\nok,"=1+1"\n')
        self.assertEqual(report.finding_count, 1)
        self.assertEqual(report.findings[0].kind, "formula_injection")

    def test_embedded_line_break_is_smuggling(self):
        report = inspect_csv('a,b\nok,"x\r=1+1"\n')
        self.assertEqual(report.finding_count, 1)
        self.assertEqual(report.findings[0].kind, "newline_smuggling")

    def test_tab_and_semicolon_delimiters(self):
        tab_report = inspect_csv("a\tb\nok\t=1+1\n", delimiter="\t")
        self.assertEqual(tab_report.finding_count, 1)
        semi_report = inspect_csv("a;b\nok;=1+1\n", delimiter=";")
        self.assertEqual(semi_report.finding_count, 1)

    def test_newline_delimiters_are_rejected(self):
        for kwargs in ({"delimiter": "\n"}, {"quotechar": "\r"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                inspect_csv("a,b\n", **kwargs)

    def test_surrogate_input_is_rejected(self):
        with self.assertRaises(CsvShieldError):
            inspect_csv("a,b\n\ud800,ok\n")

    def test_cell_above_the_parser_field_limit_is_a_limit_error(self):
        limit = csv.field_size_limit()
        cell = "a" * (limit + 1)
        with self.assertRaises(CsvShieldLimitError):
            inspect_csv(
                "h1,h2\n" + cell + ",ok\n",
                max_cell_bytes=limit + 2,
                max_total_bytes=limit * 2,
            )


class CliMemoryBoundTests(unittest.TestCase):
    def test_oversized_file_is_rejected_before_parsing(self):
        with tempfile.NamedTemporaryFile("wb", suffix=".csv", delete=False) as handle:
            handle.write(b"a,b\nok,=1+1\n")
            path = handle.name
        try:
            result = run_cli(["inspect", path, "--max-total-bytes", "4"])
        finally:
            os.unlink(path)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"max_total_bytes", result.stderr)

    def test_oversized_stdin_is_rejected(self):
        result = run_cli(["inspect", "-", "--max-total-bytes", "4"], input_bytes=b"a,b\nok,=1+1\n")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"max_total_bytes", result.stderr)

    def test_zero_total_budget_is_a_usage_error(self):
        result = run_cli(["inspect", "-", "--max-total-bytes", "0"], input_bytes=b"a,b\n")
        self.assertEqual(result.returncode, 2)

    def test_small_clean_file_still_passes(self):
        result = run_cli(["inspect", "-"], input_bytes=b"a,b\nok,42\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"OK", result.stdout)


if __name__ == "__main__":
    unittest.main()
