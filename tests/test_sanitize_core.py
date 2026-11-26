import unittest

from pycsvshield import (
    TRIGGERS,
    CsvShieldError,
    analyze_cell,
    detect_trigger,
    is_dangerous,
    sanitize_cell,
    sanitize_row,
    sanitize_rows,
)


class CoercionTests(unittest.TestCase):
    def test_empty_string_unchanged(self):
        self.assertEqual(sanitize_cell(""), "")

    def test_none_becomes_empty(self):
        self.assertEqual(sanitize_cell(None), "")

    def test_plain_text_unchanged(self):
        self.assertEqual(sanitize_cell("hello world"), "hello world")

    def test_bool_true(self):
        self.assertEqual(sanitize_cell(True), "True")

    def test_bool_false(self):
        self.assertEqual(sanitize_cell(False), "False")

    def test_positive_int(self):
        self.assertEqual(sanitize_cell(42), "42")

    def test_negative_int_preserved(self):
        self.assertEqual(sanitize_cell(-42), "-42")

    def test_negative_float_preserved(self):
        self.assertEqual(sanitize_cell(-42.5), "-42.5")

    def test_zero_preserved(self):
        self.assertEqual(sanitize_cell(0), "0")

    def test_float_inf_has_no_trigger(self):
        self.assertEqual(sanitize_cell(float("inf")), "inf")

    def test_float_negative_inf_is_prefixed(self):
        self.assertEqual(sanitize_cell(float("-inf")), "'-inf")

    def test_float_nan_has_no_trigger(self):
        self.assertEqual(sanitize_cell(float("nan")), "nan")

    def test_object_stringified_and_sanitized(self):
        class Payload:
            def __str__(self):
                return "=1+1"

        self.assertEqual(sanitize_cell(Payload()), "'=1+1")


class NumberPreservationTests(unittest.TestCase):
    def test_decimal_string_preserved(self):
        self.assertEqual(sanitize_cell("-42.50"), "-42.50")

    def test_leading_dot_number_preserved(self):
        self.assertEqual(sanitize_cell("-.5"), "-.5")

    def test_negative_zero_preserved(self):
        self.assertEqual(sanitize_cell("-0"), "-0")

    def test_trailing_dot_number_preserved(self):
        self.assertEqual(sanitize_cell("-1."), "-1.")

    def test_lowercase_exponent_preserved(self):
        self.assertEqual(sanitize_cell("-1e-3"), "-1e-3")

    def test_uppercase_exponent_preserved(self):
        self.assertEqual(sanitize_cell("-1E+5"), "-1E+5")

    def test_float_repr_preserved(self):
        self.assertEqual(sanitize_cell(-0.0), "-0.0")

    def test_preserve_numbers_false_prefixes_integer(self):
        self.assertEqual(
            sanitize_cell(-42, preserve_numbers=False),
            "'-42",
        )

    def test_preserve_numbers_false_prefixes_float_string(self):
        self.assertEqual(
            sanitize_cell("-42.50", preserve_numbers=False),
            "'-42.50",
        )

    def test_number_with_trailing_newline_not_preserved(self):
        self.assertEqual(sanitize_cell("-42\n"), "'-42\n")

    def test_leading_space_number_not_preserved(self):
        self.assertEqual(sanitize_cell(" -42.5"), "' -42.5")

    def test_bom_before_number_not_preserved(self):
        self.assertEqual(sanitize_cell("\ufeff-42.5"), "'\ufeff-42.5")

    def test_plus_number_is_a_trigger(self):
        self.assertEqual(sanitize_cell("+42"), "'+42")

    def test_double_minus_number_is_a_trigger(self):
        self.assertEqual(sanitize_cell("--42"), "'--42")

    def test_grouped_number_is_a_trigger(self):
        self.assertEqual(sanitize_cell("-1,000"), "'-1,000")

    def test_space_after_minus_is_a_trigger(self):
        self.assertEqual(sanitize_cell("- 42"), "'- 42")

    def test_underscore_number_is_a_trigger(self):
        self.assertEqual(sanitize_cell("-1_000"), "'-1_000")

    def test_negative_nan_string_is_a_trigger(self):
        self.assertEqual(sanitize_cell("-nan"), "'-nan")

    def test_minus_at_sum_is_not_a_number(self):
        payload = "-@SUM(A1)"
        self.assertTrue(is_dangerous(payload))
        self.assertEqual(sanitize_cell(payload), "'" + payload)

    def test_minus_parenthesized_expression_is_not_a_number(self):
        payload = "-(1)"
        self.assertTrue(is_dangerous(payload))
        self.assertEqual(sanitize_cell(payload), "'" + payload)

    def test_minus_hex_literal_is_not_a_number(self):
        payload = "-0x1"
        self.assertTrue(is_dangerous(payload))
        self.assertEqual(sanitize_cell(payload), "'" + payload)

    def test_plain_positive_number_untouched(self):
        self.assertEqual(sanitize_cell("42.5"), "42.5")


class TriggerTests(unittest.TestCase):
    def test_equals_trigger(self):
        self.assertEqual(sanitize_cell("=1+1"), "'=1+1")

    def test_plus_trigger(self):
        self.assertEqual(sanitize_cell("+1+1"), "'+1+1")

    def test_at_trigger(self):
        self.assertEqual(sanitize_cell("@SUM(A1)"), "'@SUM(A1)")

    def test_minus_formula_trigger(self):
        self.assertEqual(sanitize_cell("-1+1"), "'-1+1")

    def test_pipe_trigger(self):
        self.assertEqual(sanitize_cell("|cmd"), "'|cmd")

    def test_all_triggers_detected(self):
        payloads = {
            "=": "=cmd",
            "+": "+cmd",
            "-": "-1+1",
            "@": "@cmd",
            "\t": "\t=cmd",
            "\r": "\r=cmd",
            "\n": "\n=cmd",
            "|": "|cmd",
        }
        for trigger in TRIGGERS:
            with self.subTest(trigger=trigger):
                self.assertTrue(is_dangerous(payloads[trigger]))
                self.assertEqual(detect_trigger(payloads[trigger]), "=" if trigger in "\t\r\n" else trigger)

    def test_detect_trigger_none_for_safe_text(self):
        self.assertIsNone(detect_trigger("plain"))

    def test_safe_negative_number_not_dangerous(self):
        self.assertFalse(is_dangerous("-42.50"))

    def test_dangerous_negative_expression(self):
        self.assertTrue(is_dangerous("-1+1"))

    def test_equals_after_text_is_safe(self):
        self.assertEqual(sanitize_cell("a=b"), "a=b")

    def test_pipe_after_text_is_safe(self):
        self.assertEqual(sanitize_cell("a|b"), "a|b")

    def test_dash_after_text_is_safe(self):
        self.assertEqual(sanitize_cell("a-b"), "a-b")

    def test_text_on_second_line_without_trigger_is_safe(self):
        self.assertEqual(sanitize_cell("a\nb=c"), "a\nb=c")

    def test_apostrophe_leading_value_untouched(self):
        self.assertEqual(sanitize_cell("'=1"), "'=1")

    def test_prefix_is_idempotent(self):
        payloads = ["=1+1", "-1+1", "\ufeff=cmd", "ok\r\n=cmd", "+42", "@SUM(A1)"]
        for payload in payloads:
            with self.subTest(payload=payload):
                once = sanitize_cell(payload)
                self.assertEqual(sanitize_cell(once), once)

    def test_long_safe_text_unchanged(self):
        text = "word " * 1000
        self.assertEqual(sanitize_cell(text), text)


class HiddenPrefixTests(unittest.TestCase):
    def test_leading_space_equals(self):
        self.assertEqual(sanitize_cell(" =1"), "' =1")

    def test_leading_tabs_equals(self):
        self.assertEqual(sanitize_cell("\t\t=1"), "'\t\t=1")

    def test_leading_newline_equals(self):
        self.assertEqual(sanitize_cell("\n=1"), "'\n=1")

    def test_leading_crlf_equals(self):
        self.assertEqual(sanitize_cell("\r\n=1"), "'\r\n=1")

    def test_leading_bom_equals(self):
        self.assertEqual(sanitize_cell("\ufeff=1"), "'\ufeff=1")

    def test_leading_zero_width_space_equals(self):
        self.assertEqual(sanitize_cell("\u200b=1"), "'\u200b=1")

    def test_leading_zero_width_joiner_equals(self):
        self.assertEqual(sanitize_cell("\u200d=1"), "'\u200d=1")

    def test_leading_right_to_left_override_equals(self):
        self.assertEqual(sanitize_cell("\u202e=1"), "'\u202e=1")

    def test_leading_null_equals(self):
        self.assertEqual(sanitize_cell("\x00=1"), "'\x00=1")

    def test_leading_del_equals(self):
        self.assertEqual(sanitize_cell("\x7f=1"), "'\x7f=1")

    def test_leading_soft_hyphen_equals(self):
        self.assertEqual(sanitize_cell("\u00ad=1"), "'\u00ad=1")

    def test_leading_mixed_hidden_at(self):
        self.assertEqual(sanitize_cell("\ufeff\u200b \t@SUM"), "'\ufeff\u200b \t@SUM")

    def test_non_breaking_space_equals(self):
        self.assertEqual(sanitize_cell("\u00a0=1"), "'\u00a0=1")

    def test_leading_quote_equals(self):
        self.assertEqual(sanitize_cell('"=1"'), "'\"=1\"")

    def test_hidden_only_value_unchanged(self):
        self.assertEqual(sanitize_cell("\ufeff\u200b"), "\ufeff\u200b")


class AnalysisTests(unittest.TestCase):
    def test_analyze_safe_kind(self):
        analysis = analyze_cell("hello")
        self.assertFalse(analysis.dangerous)
        self.assertEqual(analysis.kind, "safe")

    def test_analyze_number_kind(self):
        analysis = analyze_cell("-42.5")
        self.assertFalse(analysis.dangerous)
        self.assertEqual(analysis.kind, "number")

    def test_analyze_text_kind_for_apostrophe(self):
        analysis = analyze_cell("'=1")
        self.assertEqual(analysis.kind, "text")

    def test_analyze_formula_position(self):
        analysis = analyze_cell("\ufeff=1")
        self.assertTrue(analysis.dangerous)
        self.assertEqual(analysis.trigger, "=")
        self.assertEqual(analysis.position, 1)

    def test_analyze_smuggling_kind(self):
        analysis = analyze_cell("ok\n=1")
        self.assertTrue(analysis.dangerous)
        self.assertEqual(analysis.kind, "smuggling")
        self.assertEqual(analysis.position, 3)

    def test_analyze_empty(self):
        self.assertFalse(analyze_cell("").dangerous)


class ModeTests(unittest.TestCase):
    def test_reject_mode_raises(self):
        with self.assertRaises(CsvShieldError):
            sanitize_cell("=1+1", mode="reject")

    def test_reject_error_is_value_error(self):
        with self.assertRaises(ValueError):
            sanitize_cell("@SUM(A1)", mode="reject")

    def test_reject_error_mentions_offset(self):
        with self.assertRaises(CsvShieldError) as caught:
            sanitize_cell("\ufeff=1", mode="reject")
        self.assertIn("offset 1", str(caught.exception))

    def test_strip_mode_equals(self):
        self.assertEqual(sanitize_cell("=1+1", mode="strip"), "1+1")

    def test_strip_mode_at(self):
        self.assertEqual(sanitize_cell("@SUM(A1)", mode="strip"), "SUM(A1)")

    def test_strip_mode_hidden_prefix(self):
        self.assertEqual(sanitize_cell("\ufeff\u200b=1", mode="strip"), "1")

    def test_strip_mode_repeated_trigger(self):
        self.assertEqual(sanitize_cell("==1", mode="strip"), "1")

    def test_strip_mode_negative_expression(self):
        self.assertEqual(sanitize_cell("-1+1", mode="strip"), "1+1")

    def test_strip_mode_embedded_newline_prefixed(self):
        self.assertEqual(sanitize_cell("abc\n=1", mode="strip"), "'abc\n=1")

    def test_strip_mode_partial_formula_prefixed(self):
        self.assertEqual(sanitize_cell("=1\n=2", mode="strip"), "'1\n=2")

    def test_invalid_mode_raises(self):
        with self.assertRaises(ValueError):
            sanitize_cell("x", mode="block")


class RowTests(unittest.TestCase):
    def test_sanitize_row_returns_list(self):
        result = sanitize_row(("a", "=1"))
        self.assertIsInstance(result, list)
        self.assertEqual(result, ["a", "'=1"])

    def test_sanitize_row_mixed_types(self):
        self.assertEqual(sanitize_row([None, -1.5, "=x"]), ["", "-1.5", "'=x"])

    def test_sanitize_row_accepts_generator(self):
        self.assertEqual(sanitize_row(value for value in ["=1", "ok"]), ["'=1", "ok"])

    def test_sanitize_row_mode(self):
        self.assertEqual(sanitize_row(["=1"], mode="strip"), ["1"])

    def test_sanitize_rows_lazy(self):
        output = list(sanitize_rows([["=1"], ["ok", "-2"]]))
        self.assertEqual(output, [["'=1"], ["ok", "-2"]])


if __name__ == "__main__":
    unittest.main()
