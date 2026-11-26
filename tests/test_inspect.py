import unittest

from pycsvshield import CsvShieldError, CsvShieldLimitError, inspect_csv


class CleanInputTests(unittest.TestCase):
    def test_clean_csv(self):
        report = inspect_csv("name,value\nalice,42\n")
        self.assertTrue(report.clean)
        self.assertEqual(report.row_count, 2)
        self.assertEqual(report.column_count, 2)

    def test_empty_text(self):
        report = inspect_csv("")
        self.assertTrue(report.clean)
        self.assertEqual(report.row_count, 0)
        self.assertEqual(report.column_count, 0)

    def test_header_only(self):
        report = inspect_csv("a,b\n")
        self.assertTrue(report.clean)
        self.assertEqual(report.row_count, 1)

    def test_negative_number_is_not_a_finding(self):
        report = inspect_csv("amount\n-42.50\n")
        self.assertTrue(report.clean)

    def test_negative_exponent_is_not_a_finding(self):
        report = inspect_csv("amount\n-1e-3\n")
        self.assertTrue(report.clean)

    def test_text_containing_equals_is_clean(self):
        report = inspect_csv("expr\na=b\n")
        self.assertTrue(report.clean)

    def test_quoted_multiline_text_is_clean(self):
        report = inspect_csv('note\n"line one\nline two"\n')
        self.assertTrue(report.clean)

    def test_ragged_rows_report_widest(self):
        report = inspect_csv("a,b\nc\n")
        self.assertEqual(report.column_count, 2)


class FormulaFindingTests(unittest.TestCase):
    def test_equals_formula_finding(self):
        report = inspect_csv("name,value\nx,=1+1\n")
        self.assertFalse(report.clean)
        self.assertEqual(report.finding_count, 1)
        finding = report.findings[0]
        self.assertEqual(finding.row, 2)
        self.assertEqual(finding.column, 2)
        self.assertEqual(finding.kind, "formula_injection")
        self.assertEqual(finding.trigger, "=")

    def test_negative_expression_finding(self):
        report = inspect_csv("name,value\nx,-1+1\n")
        self.assertEqual(report.findings[0].trigger, "-")

    def test_at_formula_finding(self):
        report = inspect_csv("name,value\nx,@SUM(A1)\n")
        self.assertEqual(report.findings[0].trigger, "@")

    def test_hidden_prefix_formula_finding(self):
        report = inspect_csv("name,value\nx,\ufeff=cmd\n")
        self.assertEqual(report.findings[0].row, 2)
        self.assertEqual(report.findings[0].kind, "formula_injection")

    def test_embedded_line_finding(self):
        report = inspect_csv('name,value\nx,"ok\n=1+1"\n')
        self.assertEqual(report.findings[0].kind, "newline_smuggling")

    def test_multiple_findings_sorted(self):
        report = inspect_csv("a,b,c\n=1,ok,@x\nok,=2,ok\n")
        positions = [(item.row, item.column) for item in report.findings]
        self.assertEqual(positions, [(2, 1), (2, 3), (3, 2)])

    def test_finding_positions_are_one_based(self):
        report = inspect_csv("v\n=1\n")
        self.assertEqual(report.findings[0].row, 2)
        self.assertEqual(report.findings[0].column, 1)

    def test_no_header_mode_flags_first_row_formula(self):
        report = inspect_csv("=cmd\na\n", has_header=False)
        self.assertEqual(report.findings[0].row, 1)

    def test_no_header_mode_skips_header_policy(self):
        report = inspect_csv("__proto__\na\n", has_header=False)
        self.assertTrue(report.clean)


class HeaderFindingTests(unittest.TestCase):
    def test_formula_header_finding(self):
        report = inspect_csv("=cmd,x\na,b\n")
        self.assertEqual(report.findings[0].kind, "formula_injection")
        self.assertEqual(report.findings[0].row, 1)

    def test_proto_header_finding(self):
        report = inspect_csv("__proto__,x\na,b\n")
        self.assertEqual(report.findings[0].kind, "header_attack")

    def test_class_header_finding(self):
        report = inspect_csv("__class__,x\na,b\n")
        self.assertEqual(report.findings[0].kind, "header_attack")

    def test_obfuscated_proto_header_finding(self):
        report = inspect_csv("\ufeff__pro\u200bto__,x\na,b\n")
        kinds = [finding.kind for finding in report.findings]
        self.assertIn("header_attack", kinds)

    def test_control_header_finding(self):
        report = inspect_csv("\ufeffname,x\na,b\n")
        self.assertEqual(report.findings[0].kind, "header_control")

    def test_header_trigger_and_control_both_reported(self):
        report = inspect_csv("\ufeff=cmd,x\na,b\n")
        kinds = [finding.kind for finding in report.findings]
        self.assertEqual(kinds, ["formula_injection", "header_control"])

    def test_blank_line_before_header_still_checked(self):
        report = inspect_csv("\n__proto__,x\na,b\n")
        self.assertEqual(report.findings[0].kind, "header_attack")
        self.assertEqual(report.findings[0].row, 2)

    def test_blank_line_before_formula_header_still_checked(self):
        report = inspect_csv("\n=cmd,x\na,b\n")
        self.assertEqual(report.findings[0].kind, "formula_injection")
        self.assertEqual(report.findings[0].row, 2)

    def test_clean_header_has_no_finding(self):
        report = inspect_csv("First Name,value\na,b\n")
        self.assertTrue(report.clean)


class LimitTests(unittest.TestCase):
    def test_max_rows_exceeded(self):
        with self.assertRaises(CsvShieldLimitError):
            inspect_csv("a\nb\nc\n", max_rows=2)

    def test_max_rows_boundary_allowed(self):
        report = inspect_csv("a\nb\n", max_rows=2)
        self.assertEqual(report.row_count, 2)

    def test_max_cols_exceeded(self):
        with self.assertRaises(CsvShieldLimitError):
            inspect_csv("a,b,c\n", max_cols=2)

    def test_max_cols_boundary_allowed(self):
        report = inspect_csv("a,b\n", max_cols=2)
        self.assertEqual(report.column_count, 2)

    def test_max_cell_bytes_exceeded(self):
        with self.assertRaises(CsvShieldLimitError):
            inspect_csv("abcdef\n", max_cell_bytes=5)

    def test_max_cell_bytes_boundary_allowed(self):
        report = inspect_csv("abcde\n", max_cell_bytes=5)
        self.assertTrue(report.clean)

    def test_max_cell_bytes_counts_utf8(self):
        with self.assertRaises(CsvShieldLimitError):
            inspect_csv("\u00e9\n", max_cell_bytes=1)

    def test_max_total_bytes_exceeded(self):
        with self.assertRaises(CsvShieldLimitError):
            inspect_csv("a,b\n", max_total_bytes=3)

    def test_max_total_bytes_boundary_allowed(self):
        report = inspect_csv("a,b\n", max_total_bytes=4)
        self.assertEqual(report.row_count, 1)

    def test_zero_limit_rejected(self):
        for name in ("max_rows", "max_cols", "max_cell_bytes", "max_total_bytes"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    inspect_csv("a\n", **{name: 0})

    def test_negative_limit_rejected(self):
        with self.assertRaises(ValueError):
            inspect_csv("a\n", max_rows=-1)

    def test_bool_limit_rejected(self):
        with self.assertRaises(ValueError):
            inspect_csv("a\n", max_cols=True)

    def test_string_limit_rejected(self):
        with self.assertRaises(ValueError):
            inspect_csv("a\n", max_total_bytes="10")


class FormatTests(unittest.TestCase):
    def test_tsv_formula_flagged(self):
        report = inspect_csv("name\tvalue\nx\t=1+1\n", delimiter="\t")
        self.assertEqual(report.findings[0].column, 2)

    def test_tsv_clean(self):
        report = inspect_csv("name\tvalue\nx\t42\n", delimiter="\t")
        self.assertTrue(report.clean)

    def test_tsv_comma_is_plain_text(self):
        report = inspect_csv("name\tvalue\nx\ta,b\n", delimiter="\t")
        self.assertTrue(report.clean)

    def test_multichar_delimiter_rejected(self):
        with self.assertRaises(ValueError):
            inspect_csv("a\n", delimiter="||")

    def test_same_delimiter_and_quote_rejected(self):
        with self.assertRaises(ValueError):
            inspect_csv("a\n", delimiter='"', quotechar='"')

    def test_multichar_quotechar_rejected(self):
        with self.assertRaises(ValueError):
            inspect_csv("a\n", quotechar="''")

    def test_non_string_text_rejected(self):
        with self.assertRaises(TypeError):
            inspect_csv(b"a,b\n")

    def test_malformed_csv_raises(self):
        with self.assertRaises(CsvShieldError):
            inspect_csv('a,"b')

    def test_malformed_csv_mentions_line(self):
        with self.assertRaises(CsvShieldError) as caught:
            inspect_csv('a,"b')
        self.assertIn("line", str(caught.exception))


class ReportTests(unittest.TestCase):
    def test_report_clean_property(self):
        self.assertTrue(inspect_csv("a\nb\n").clean)
        self.assertFalse(inspect_csv("a\n=1\n").clean)

    def test_report_to_dict_shape(self):
        payload = inspect_csv("v\n=1\n").to_dict()
        self.assertEqual(
            sorted(payload),
            [
                "clean",
                "column_count",
                "finding_count",
                "findings",
                "has_header",
                "row_count",
            ],
        )
        self.assertFalse(payload["clean"])
        self.assertEqual(payload["findings"][0]["row"], 2)

    def test_has_header_flag_preserved(self):
        self.assertFalse(inspect_csv("a\n", has_header=False).has_header)

    def test_preview_escapes_newline(self):
        report = inspect_csv('v\n"ok\n=1"\n')
        self.assertIn("\\n", report.findings[0].preview)

    def test_preview_escapes_bom(self):
        report = inspect_csv("\ufeff=1\nx\n")
        self.assertTrue(report.findings[0].preview.startswith("\\ufeff"))

    def test_preview_truncates_long_cell(self):
        report = inspect_csv("=" + "a" * 200 + "\n", max_cell_bytes=4096)
        self.assertTrue(report.findings[0].preview.endswith("..."))

    def test_to_dict_findings_are_plain_types(self):
        payload = inspect_csv("v\n=1\n").to_dict()
        finding = payload["findings"][0]
        self.assertIsInstance(finding["row"], int)
        self.assertIsInstance(finding["trigger"], str)
        self.assertIsInstance(finding["preview"], str)


if __name__ == "__main__":
    unittest.main()
