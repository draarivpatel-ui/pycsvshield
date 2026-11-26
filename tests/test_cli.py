import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")


def run_cli(args, input_text=None):
    env = os.environ.copy()
    env["PYTHONPATH"] = SRC
    return subprocess.run(
        [sys.executable, "-m", "pycsvshield"] + args,
        input=input_text,
        capture_output=True,
        text=True,
        cwd=ROOT,
        env=env,
    )


class CliTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)

    def write_file(self, name, content, encoding="utf-8"):
        path = os.path.join(self.tmpdir.name, name)
        if isinstance(content, bytes):
            with open(path, "wb") as handle:
                handle.write(content)
        else:
            with open(path, "w", encoding=encoding, newline="") as handle:
                handle.write(content)
        return path


class InspectCliTests(CliTestCase):
    def test_clean_file_exit_zero(self):
        path = self.write_file("clean.csv", "name,value\nalice,42\n")
        result = run_cli(["inspect", path])
        self.assertEqual(result.returncode, 0)
        self.assertIn("OK: no findings", result.stdout)

    def test_formula_file_exit_one(self):
        path = self.write_file("bad.csv", "name,value\nx,=1+1\n")
        result = run_cli(["inspect", path])
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL", result.stdout)

    def test_human_output_has_row_and_kind(self):
        path = self.write_file("bad.csv", "name,value\nx,=1+1\n")
        result = run_cli(["inspect", path])
        self.assertIn("row 2, column 2", result.stdout)
        self.assertIn("formula_injection", result.stdout)

    def test_empty_file_is_clean(self):
        path = self.write_file("empty.csv", "")
        result = run_cli(["inspect", path])
        self.assertEqual(result.returncode, 0)

    def test_json_clean_report(self):
        path = self.write_file("clean.csv", "a,b\n1,2\n")
        result = run_cli(["inspect", "--json", path])
        payload = json.loads(result.stdout)
        self.assertTrue(payload["clean"])
        self.assertEqual(payload["findings"], [])

    def test_json_findings_report(self):
        path = self.write_file("bad.csv", "a,b\n1,=2\n")
        result = run_cli(["inspect", "--json", path])
        payload = json.loads(result.stdout)
        self.assertFalse(payload["clean"])
        self.assertEqual(payload["finding_count"], 1)
        self.assertEqual(payload["findings"][0]["trigger"], "=")

    def test_stdin_input(self):
        result = run_cli(["inspect", "-"], input_text="a\n=1\n")
        self.assertEqual(result.returncode, 1)

    def test_stdin_clean_input(self):
        result = run_cli(["inspect", "-"], input_text="a\n1\n")
        self.assertEqual(result.returncode, 0)

    def test_tab_delimiter_flag(self):
        path = self.write_file("data.tsv", "name\tvalue\nx\t=1+1\n")
        result = run_cli(["inspect", "--delimiter", "\\t", path])
        self.assertEqual(result.returncode, 1)
        self.assertIn("column 2", result.stdout)

    def test_no_header_flag(self):
        path = self.write_file("data.csv", "__proto__\na\n")
        self.assertEqual(run_cli(["inspect", path]).returncode, 1)
        self.assertEqual(run_cli(["inspect", "--no-header", path]).returncode, 0)

    def test_header_attack_exit_one(self):
        path = self.write_file("data.csv", "__class__,x\na,b\n")
        result = run_cli(["inspect", path])
        self.assertEqual(result.returncode, 1)
        self.assertIn("header_attack", result.stdout)

    def test_malformed_csv_exit_two(self):
        path = self.write_file("bad.csv", 'a,"b')
        result = run_cli(["inspect", path])
        self.assertEqual(result.returncode, 2)
        self.assertIn("error", result.stderr)

    def test_missing_file_exit_two(self):
        result = run_cli(["inspect", os.path.join(self.tmpdir.name, "nope.csv")])
        self.assertEqual(result.returncode, 2)
        self.assertIn("error", result.stderr)

    def test_directory_input_exit_two(self):
        result = run_cli(["inspect", self.tmpdir.name])
        self.assertEqual(result.returncode, 2)

    def test_invalid_utf8_exit_two(self):
        path = self.write_file("bad.csv", b"\xff\xfe=1\n")
        result = run_cli(["inspect", path])
        self.assertEqual(result.returncode, 2)
        self.assertIn("UTF-8", result.stderr)

    def test_max_rows_limit_exit_two(self):
        path = self.write_file("data.csv", "a\nb\nc\n")
        result = run_cli(["inspect", "--max-rows", "2", path])
        self.assertEqual(result.returncode, 2)
        self.assertIn("resource limit", result.stderr)

    def test_invalid_delimiter_exit_two(self):
        path = self.write_file("data.csv", "a,b\n")
        result = run_cli(["inspect", "--delimiter", "||", path])
        self.assertEqual(result.returncode, 2)

    def test_invalid_limit_value_exit_two(self):
        path = self.write_file("data.csv", "a,b\n")
        result = run_cli(["inspect", "--max-rows", "0", path])
        self.assertEqual(result.returncode, 2)
        self.assertIn("error", result.stderr)


class ArgumentTests(CliTestCase):
    def test_version_exit_zero(self):
        result = run_cli(["--version"])
        self.assertEqual(result.returncode, 0)
        self.assertIn("pycsvshield 1.0.0", result.stdout)

    def test_help_exit_zero(self):
        result = run_cli(["--help"])
        self.assertEqual(result.returncode, 0)
        self.assertIn("inspect", result.stdout)

    def test_no_arguments_exit_two(self):
        self.assertEqual(run_cli([]).returncode, 2)

    def test_unknown_command_exit_two(self):
        self.assertEqual(run_cli(["scan", "x"]).returncode, 2)


if __name__ == "__main__":
    unittest.main()
