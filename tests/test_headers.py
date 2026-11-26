import unittest

from pycsvshield import (
    CsvShieldError,
    CsvShieldHeaderError,
    CsvShieldLimitError,
    header_has_control_chars,
    is_forbidden_header,
    sanitize_header,
)


class ErrorHierarchyTests(unittest.TestCase):
    def test_header_error_is_csvshield_error(self):
        self.assertTrue(issubclass(CsvShieldHeaderError, CsvShieldError))

    def test_limit_error_is_csvshield_error(self):
        self.assertTrue(issubclass(CsvShieldLimitError, CsvShieldError))

    def test_csvshield_error_is_value_error(self):
        self.assertTrue(issubclass(CsvShieldError, ValueError))


class HeaderSanitizationTests(unittest.TestCase):
    def test_plain_header_unchanged(self):
        self.assertEqual(sanitize_header("customer_name"), "customer_name")

    def test_header_with_spaces_unchanged(self):
        self.assertEqual(sanitize_header("First Name"), "First Name")

    def test_unicode_header_unchanged(self):
        self.assertEqual(sanitize_header("prix_unitaire"), "prix_unitaire")

    def test_formula_header_prefixed(self):
        self.assertEqual(sanitize_header("=cmd|'!A0"), "'=cmd|'!A0")

    def test_formula_header_reject_mode(self):
        with self.assertRaises(CsvShieldError):
            sanitize_header("@SUM(A1)", mode="reject")

    def test_formula_header_strip_mode(self):
        self.assertEqual(sanitize_header("=cmd", mode="strip"), "cmd")

    def test_numeric_header_forced_to_text(self):
        self.assertEqual(sanitize_header("-42"), "'-42")

    def test_empty_header(self):
        self.assertEqual(sanitize_header(""), "")

    def test_none_header(self):
        self.assertEqual(sanitize_header(None), "")

    def test_header_idempotent(self):
        once = sanitize_header("\ufeff=cmd")
        self.assertEqual(sanitize_header(once), once)

    def test_header_newline_removed(self):
        self.assertEqual(sanitize_header("na\nme"), "name")

    def test_header_tab_removed(self):
        self.assertEqual(sanitize_header("na\tme"), "name")

    def test_header_null_removed(self):
        self.assertEqual(sanitize_header("na\x00me"), "name")

    def test_header_bom_removed_then_formula_prefixed(self):
        self.assertEqual(sanitize_header("\ufeff=cmd"), "'=cmd")

    def test_header_zero_width_removed(self):
        self.assertEqual(sanitize_header("na\u200bme"), "name")

    def test_header_soft_hyphen_removed(self):
        self.assertEqual(sanitize_header("na\u00adme"), "name")

    def test_header_bidi_override_removed(self):
        self.assertEqual(sanitize_header("na\u202eme"), "name")

    def test_header_only_control_chars_becomes_empty(self):
        self.assertEqual(sanitize_header("\n\r\t"), "")

    def test_header_raw_quotes_kept_and_prefixed(self):
        self.assertEqual(sanitize_header('"=1"'), '\'"=1"')


class ForbiddenHeaderTests(unittest.TestCase):
    def test_proto_forbidden(self):
        self.assertTrue(is_forbidden_header("__proto__"))

    def test_class_forbidden(self):
        self.assertTrue(is_forbidden_header("__class__"))

    def test_init_forbidden(self):
        self.assertTrue(is_forbidden_header("__init__"))

    def test_globals_forbidden(self):
        self.assertTrue(is_forbidden_header("__globals__"))

    def test_builtins_forbidden(self):
        self.assertTrue(is_forbidden_header("__builtins__"))

    def test_dict_forbidden(self):
        self.assertTrue(is_forbidden_header("__dict__"))

    def test_mro_forbidden(self):
        self.assertTrue(is_forbidden_header("__mro__"))

    def test_subclasses_forbidden(self):
        self.assertTrue(is_forbidden_header("__subclasses__"))

    def test_constructor_forbidden(self):
        self.assertTrue(is_forbidden_header("constructor"))

    def test_prototype_forbidden(self):
        self.assertTrue(is_forbidden_header("prototype"))

    def test_case_insensitive_forbidden(self):
        self.assertTrue(is_forbidden_header("__PROTO__"))

    def test_zero_width_obfuscated_proto_forbidden(self):
        self.assertTrue(is_forbidden_header("__pro\u200bto__"))

    def test_bom_and_space_obfuscated_proto_forbidden(self):
        self.assertTrue(is_forbidden_header(" \ufeff__proto__ "))

    def test_double_underscore_name_forbidden(self):
        self.assertTrue(is_forbidden_header("__repr__"))

    def test_normal_name_allowed(self):
        self.assertFalse(is_forbidden_header("proto"))

    def test_normal_dunder_like_name_allowed(self):
        self.assertFalse(is_forbidden_header("_proto_"))

    def test_empty_header_allowed(self):
        self.assertFalse(is_forbidden_header(""))

    def test_proto_header_raises(self):
        with self.assertRaises(CsvShieldHeaderError):
            sanitize_header("__proto__")

    def test_class_header_raises(self):
        with self.assertRaises(CsvShieldHeaderError):
            sanitize_header("__class__")

    def test_obfuscated_proto_header_raises(self):
        with self.assertRaises(CsvShieldHeaderError):
            sanitize_header("\ufeff__pro\u200bto__")

    def test_constructor_header_raises(self):
        with self.assertRaises(CsvShieldHeaderError):
            sanitize_header("constructor")


class HeaderControlCharacterTests(unittest.TestCase):
    def test_plain_header_has_no_control_chars(self):
        self.assertFalse(header_has_control_chars("First Name"))

    def test_regular_space_is_allowed(self):
        self.assertFalse(header_has_control_chars("a b"))

    def test_newline_is_control(self):
        self.assertTrue(header_has_control_chars("a\nb"))

    def test_tab_is_control(self):
        self.assertTrue(header_has_control_chars("a\tb"))

    def test_null_is_control(self):
        self.assertTrue(header_has_control_chars("a\x00b"))

    def test_bom_is_control(self):
        self.assertTrue(header_has_control_chars("\ufeffa"))

    def test_zero_width_is_control(self):
        self.assertTrue(header_has_control_chars("a\u200bb"))

    def test_bidi_override_is_control(self):
        self.assertTrue(header_has_control_chars("a\u202eb"))

    def test_del_is_control(self):
        self.assertTrue(header_has_control_chars("a\x7fb"))


if __name__ == "__main__":
    unittest.main()
