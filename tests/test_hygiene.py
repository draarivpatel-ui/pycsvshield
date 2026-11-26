import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src", "pycsvshield")
TEXT_SUFFIXES = (".py", ".md", ".toml", ".yml", ".yaml", ".txt", ".cfg", ".ini")
SKIP_DIRS = {".git", "__pycache__", ".venv", "build", "dist", ".mypy_cache"}


def iter_text_files(base, skip_dirs=SKIP_DIRS):
    for root, dirs, files in os.walk(base):
        dirs[:] = [
            name
            for name in dirs
            if name not in skip_dirs and not name.endswith(".egg-info")
        ]
        for name in sorted(files):
            if name == "LICENSE" or name.endswith(TEXT_SUFFIXES):
                path = os.path.join(root, name)
                with open(path, "r", encoding="utf-8") as handle:
                    yield path, handle.read()


class RepositoryHygieneTests(unittest.TestCase):
    def test_no_user_home_paths_are_tracked(self):
        needle = "/" + "Users" + "/"
        offenders = [
            path for path, text in iter_text_files(ROOT) if needle in text
        ]
        self.assertEqual(offenders, [])

    def test_no_personal_name_is_tracked(self):
        needle = "aa" + "riv"
        offenders = [
            path
            for path, text in iter_text_files(ROOT)
            if needle in text.lower().replace("draarivpatel-ui", "")
        ]
        self.assertEqual(offenders, [])

    def test_no_typographic_dashes_are_tracked(self):
        dashes = (chr(0x2013), chr(0x2014))
        offenders = [
            path
            for path, text in iter_text_files(ROOT)
            if any(dash in text for dash in dashes)
        ]
        self.assertEqual(offenders, [])

    def test_non_ascii_source_is_escaped(self):
        offenders = []
        for path, text in iter_text_files(ROOT):
            if path.endswith(".py") and any(ord(ch) > 127 for ch in text):
                offenders.append(path)
        self.assertEqual(offenders, [])

    def test_runtime_source_has_no_io_imports(self):
        forbidden = (
            "os",
            "pathlib",
            "socket",
            "subprocess",
            "urllib",
            "http",
            "requests",
            "httpx",
            "tempfile",
            "shutil",
        )
        pattern = re.compile(
            r"^\s*(?:from|import)\s+(?:%s)\b" % "|".join(forbidden),
            re.MULTILINE,
        )
        offenders = []
        for path, text in iter_text_files(SRC):
            if path.endswith(".py") and pattern.search(text):
                offenders.append(path)
        self.assertEqual(offenders, [])

    def test_py_typed_marker_exists(self):
        self.assertTrue(os.path.isfile(os.path.join(SRC, "py.typed")))

    def test_license_is_mit(self):
        path = os.path.join(ROOT, "LICENSE")
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("MIT License", text)
        self.assertIn("WITHOUT WARRANTY", text)


if __name__ == "__main__":
    unittest.main()
