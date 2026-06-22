import tempfile
import unittest
from pathlib import Path

from utils import compile_patterns, dedupe_preserve_order, find_iocs, important_lines


class UtilsTests(unittest.TestCase):
    def test_ioc_detection_case_insensitive(self):
        fixture_path = Path(__file__).parent / "fixtures" / "sample_strings.txt"
        text = fixture_path.read_text(encoding="utf-8")
        patterns = compile_patterns()
        iocs = find_iocs(text, patterns)
        self.assertIn("FLAG{example_secret}", iocs)
        self.assertIn("ctf{demo_flag}", iocs)

    def test_important_lines(self):
        lines = important_lines("hello\nflag{a}\nworld")
        self.assertEqual(lines, ["flag{a}"])

    def test_dedupe(self):
        self.assertEqual(dedupe_preserve_order(["a", "b", "a"]), ["a", "b"])


if __name__ == "__main__":
    unittest.main()
