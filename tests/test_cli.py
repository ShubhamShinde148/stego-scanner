import argparse
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PIL import Image

import scanner


class CliTests(unittest.TestCase):
    def test_run_cli_rejects_unsupported_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "sample.txt"
            bad.write_text("x", encoding="utf-8")
            args = argparse.Namespace(
                file=str(bad),
                output=tmp,
                timeout=1,
                txt_report=None,
                json_report=None,
                check_tools=False,
            )
            rc = scanner.run_cli(args)
            self.assertEqual(rc, 1)

    @patch("scanner.report_to_text", return_value="ok")
    @patch("scanner.scan_file")
    @patch("scanner.check_tools", return_value={"required": [], "missing": []})
    def test_run_cli_generates_reports(self, _check_tools, mock_scan, _report_text):
        with tempfile.TemporaryDirectory() as tmp:
            img_path = Path(tmp) / "sample.png"
            Image.new("RGB", (2, 2), color=(0, 1, 2)).save(img_path)
            txt_path = Path(tmp) / "out.txt"
            json_path = Path(tmp) / "out.json"

            mock_scan.return_value = {
                "summary": {"ioc_count": 0, "suspicious_metadata_count": 0, "carved_files_count": 0},
                "indicators": [],
                "steps": [],
                "entropy_findings": [],
                "offset_findings": [],
            }

            args = argparse.Namespace(
                file=str(img_path),
                output=tmp,
                timeout=1,
                txt_report=str(txt_path),
                json_report=str(json_path),
                check_tools=False,
            )

            rc = scanner.run_cli(args)
            self.assertEqual(rc, 0)
            self.assertTrue(txt_path.exists())
            self.assertTrue(json_path.exists())
            mock_scan.assert_called_once()


if __name__ == "__main__":
    unittest.main()
