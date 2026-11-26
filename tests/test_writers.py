import csv
import io
import unittest

from pycsvshield import (
    CsvShieldError,
    CsvShieldHeaderError,
    SafeCsvWriter,
    SafeDictWriter,
    dumps_safe_csv,
    dumps_safe_csv_dicts,
    inspect_csv,
)


def render(write):
    buffer = io.StringIO(newline="")
    write(buffer)
    return buffer.getvalue()


class SafeCsvWriterTests(unittest.TestCase):
    def test_writer_sanitizes_formula(self):
        output = render(lambda buffer: SafeCsvWriter(buffer).writerow(["x", "=1+1"]))
        self.assertEqual(output, "x,'=1+1\r\n")

    def test_writer_preserves_negative_number(self):
        output = render(lambda buffer: SafeCsvWriter(buffer).writerow(["-42.50"]))
        self.assertEqual(output, "-42.50\r\n")

    def test_writer_writerows(self):
        def write(buffer):
            writer = SafeCsvWriter(buffer)
            writer.writerows([["=1"], ["ok"]])

        self.assertEqual(render(write), "'=1\r\nok\r\n")

    def test_writer_none_cell_is_empty(self):
        output = render(lambda b: SafeCsvWriter(b).writerow([None]))
        rows = list(csv.reader(io.StringIO(output, newline="")))
        self.assertEqual(rows, [[""]])

    def test_writer_embedded_newline_quoted(self):
        output = render(lambda b: SafeCsvWriter(b).writerow(["ok\n=1"]))
        self.assertEqual(output, '"\'ok\n=1"\r\n')

    def test_writer_roundtrip_single_cell(self):
        output = render(lambda b: SafeCsvWriter(b).writerow(["ok\n=1"]))
        rows = list(csv.reader(io.StringIO(output, newline="")))
        self.assertEqual(rows, [["'ok\n=1"]])

    def test_writer_custom_delimiter(self):
        output = render(
            lambda b: SafeCsvWriter(b, delimiter=";").writerow(["a", "=1"])
        )
        self.assertEqual(output, "a;'=1\r\n")

    def test_writer_custom_lineterminator(self):
        output = render(
            lambda b: SafeCsvWriter(b, lineterminator="\n").writerow(["=1"])
        )
        self.assertEqual(output, "'=1\n")

    def test_writer_excel_tab_dialect(self):
        output = render(
            lambda b: SafeCsvWriter(b, dialect="excel-tab").writerow(["a", "=1"])
        )
        self.assertEqual(output, "a\t'=1\r\n")

    def test_writer_reject_mode_raises(self):
        def write(buffer):
            SafeCsvWriter(buffer, mode="reject").writerow(["=1"])

        with self.assertRaises(CsvShieldError):
            render(write)

    def test_writer_strip_mode(self):
        output = render(lambda b: SafeCsvWriter(b, mode="strip").writerow(["=1+1"]))
        self.assertEqual(output, "1+1\r\n")

    def test_writer_invalid_mode_raises(self):
        with self.assertRaises(ValueError):
            SafeCsvWriter(io.StringIO(), mode="allow")

    def test_writer_exposes_dialect(self):
        writer = SafeCsvWriter(io.StringIO())
        self.assertEqual(writer.dialect.delimiter, ",")

    def test_writer_boolean_cell(self):
        output = render(lambda b: SafeCsvWriter(b).writerow([True, False]))
        self.assertEqual(output, "True,False\r\n")


class SafeDictWriterTests(unittest.TestCase):
    def test_dict_writer_values_sanitized(self):
        def write(buffer):
            writer = SafeDictWriter(buffer, ["a", "b"])
            writer.writerow({"a": "=1", "b": "ok"})

        self.assertEqual(render(write), "'=1,ok\r\n")

    def test_dict_writer_negative_preserved(self):
        def write(buffer):
            SafeDictWriter(buffer, ["a"]).writerow({"a": -42.5})

        self.assertEqual(render(write), "-42.5\r\n")

    def test_dict_writer_writeheader_sanitizes_formula(self):
        def write(buffer):
            SafeDictWriter(buffer, ["=cmd", "ok"]).writeheader()

        self.assertEqual(render(write), "'=cmd,ok\r\n")

    def test_dict_writer_proto_header_raises_at_init(self):
        with self.assertRaises(CsvShieldHeaderError):
            SafeDictWriter(io.StringIO(), ["__proto__"])

    def test_dict_writer_control_header_sanitized(self):
        def write(buffer):
            SafeDictWriter(buffer, ["na\nme"]).writeheader()

        self.assertEqual(render(write), "name\r\n")

    def test_dict_writer_numeric_header_forced_to_text(self):
        def write(buffer):
            SafeDictWriter(buffer, ["-42"]).writeheader()

        self.assertEqual(render(write), "'-42\r\n")

    def test_dict_writer_missing_key_uses_empty(self):
        def write(buffer):
            SafeDictWriter(buffer, ["a", "b"]).writerow({"a": "1"})

        self.assertEqual(render(write), "1,\r\n")

    def test_dict_writer_restval(self):
        def write(buffer):
            SafeDictWriter(buffer, ["a", "b"], restval="=1").writerow({"a": "1"})

        self.assertEqual(render(write), "1,'=1\r\n")

    def test_dict_writer_restval_none(self):
        def write(buffer):
            SafeDictWriter(buffer, ["a", "b"], restval=None).writerow({"a": "1"})

        self.assertEqual(render(write), "1,\r\n")

    def test_dict_writer_extras_raise(self):
        def write(buffer):
            SafeDictWriter(buffer, ["a"]).writerow({"a": "1", "b": "2"})

        with self.assertRaises(ValueError) as caught:
            render(write)
        self.assertIn("not in fieldnames", str(caught.exception))

    def test_dict_writer_extras_ignore(self):
        def write(buffer):
            SafeDictWriter(buffer, ["a"], extrasaction="ignore").writerow(
                {"a": "1", "b": "=2"}
            )

        self.assertEqual(render(write), "1\r\n")

    def test_dict_writer_invalid_extrasaction(self):
        with self.assertRaises(ValueError):
            SafeDictWriter(io.StringIO(), ["a"], extrasaction="warn")

    def test_dict_writer_writerows(self):
        def write(buffer):
            writer = SafeDictWriter(buffer, ["a", "b"])
            writer.writerows([{"a": "=1", "b": "x"}, {"a": "2", "b": "=3"}])

        self.assertEqual(render(write), "'=1,x\r\n2,'=3\r\n")

    def test_dict_writer_empty_fieldnames(self):
        def write(buffer):
            writer = SafeDictWriter(buffer, [])
            writer.writeheader()
            writer.writerow({})

        self.assertEqual(render(write), "\r\n\r\n")

    def test_dict_writer_fieldnames_copy(self):
        writer = SafeDictWriter(io.StringIO(), ["a"])
        writer.fieldnames.append("b")
        self.assertEqual(writer.fieldnames, ["a"])

    def test_dict_writer_roundtrip(self):
        def write(buffer):
            writer = SafeDictWriter(buffer, ["a", "b"])
            writer.writeheader()
            writer.writerow({"a": "=1", "b": "ok\n=2"})

        output = render(write)
        rows = list(csv.reader(io.StringIO(output, newline="")))
        self.assertEqual(rows, [["a", "b"], ["'=1", "'ok\n=2"]])

    def test_dict_writer_reject_mode(self):
        def write(buffer):
            SafeDictWriter(buffer, ["a"], mode="reject").writerow({"a": "=1"})

        with self.assertRaises(CsvShieldError):
            render(write)


class DumpsTests(unittest.TestCase):
    def test_dumps_basic(self):
        self.assertEqual(dumps_safe_csv([["a", "=1"]]), "a,'=1\r\n")

    def test_dumps_returns_string(self):
        self.assertIsInstance(dumps_safe_csv([["a"]]), str)

    def test_dumps_with_header(self):
        output = dumps_safe_csv([["a", "=1"]], header=["name", "value"])
        self.assertEqual(output, "name,value\r\na,'=1\r\n")

    def test_dumps_formula_header(self):
        output = dumps_safe_csv([["a"]], header=["=cmd"])
        self.assertEqual(output, "'=cmd\r\na\r\n")

    def test_dumps_proto_header_raises(self):
        with self.assertRaises(CsvShieldHeaderError):
            dumps_safe_csv([["a"]], header=["__proto__"])

    def test_dumps_no_rows_no_header(self):
        self.assertEqual(dumps_safe_csv([]), "")

    def test_dumps_header_only(self):
        self.assertEqual(dumps_safe_csv([], header=["a", "b"]), "a,b\r\n")

    def test_dumps_negative_number_preserved(self):
        self.assertEqual(dumps_safe_csv([[-42.5]]), "-42.5\r\n")

    def test_dumps_none_cell(self):
        self.assertEqual(dumps_safe_csv([[None, "x"]]), ",x\r\n")

    def test_dumps_custom_delimiter(self):
        self.assertEqual(dumps_safe_csv([["a", "=1"]], delimiter=";"), "a;'=1\r\n")

    def test_dumps_custom_lineterminator(self):
        self.assertEqual(dumps_safe_csv([["=1"]], lineterminator="\n"), "'=1\n")

    def test_dumps_quote_all(self):
        output = dumps_safe_csv([["a", "=1"]], quoting=csv.QUOTE_ALL)
        self.assertEqual(output, '"a","\'=1"\r\n')

    def test_dumps_embedded_newline(self):
        output = dumps_safe_csv([["ok\n=1"]])
        rows = list(csv.reader(io.StringIO(output, newline="")))
        self.assertEqual(rows, [["'ok\n=1"]])

    def test_dumps_default_quoting_minimal(self):
        output = dumps_safe_csv([["plain text", "x"]] , quoting=csv.QUOTE_MINIMAL)
        self.assertEqual(output, "plain text,x\r\n")

    def test_dumps_already_prefixed_not_doubled(self):
        self.assertEqual(dumps_safe_csv([["'=1"]]), "'=1\r\n")

    def test_dumps_output_is_clean_when_inspected(self):
        output = dumps_safe_csv([["=1", "-1+1", "@SUM(A1)"]], header=["a", "b", "c"])
        self.assertTrue(inspect_csv(output).clean)

    def test_dumps_reject_mode(self):
        with self.assertRaises(CsvShieldError):
            dumps_safe_csv([["=1"]], mode="reject")

    def test_dumps_invalid_mode(self):
        with self.assertRaises(ValueError):
            dumps_safe_csv([["a"]], mode="allow")


class DumpsDictTests(unittest.TestCase):
    def test_dumps_dicts_with_header(self):
        output = dumps_safe_csv_dicts([{"a": "=1", "b": "ok"}], ["a", "b"])
        self.assertEqual(output, "a,b\r\n'=1,ok\r\n")

    def test_dumps_dicts_without_header(self):
        output = dumps_safe_csv_dicts(
            [{"a": "=1"}], ["a"], write_header=False
        )
        self.assertEqual(output, "'=1\r\n")

    def test_dumps_dicts_restval(self):
        output = dumps_safe_csv_dicts(
            [{"a": "1"}], ["a", "b"], restval="=2"
        )
        self.assertEqual(output, "a,b\r\n1,'=2\r\n")

    def test_dumps_dicts_extra_key_raises(self):
        with self.assertRaises(ValueError):
            dumps_safe_csv_dicts([{"a": "1", "z": "2"}], ["a"])

    def test_dumps_dicts_extra_ignored(self):
        output = dumps_safe_csv_dicts(
            [{"a": "1", "z": "=2"}], ["a"], extrasaction="ignore"
        )
        self.assertEqual(output, "a\r\n1\r\n")

    def test_dumps_dicts_formula_header(self):
        output = dumps_safe_csv_dicts([], ["=cmd"])
        self.assertEqual(output, "'=cmd\r\n")


if __name__ == "__main__":
    unittest.main()
