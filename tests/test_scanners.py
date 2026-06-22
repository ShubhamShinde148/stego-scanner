import tempfile
import unittest
from pathlib import Path

from PIL import Image

from scanners import scan_file


class ScannerTests(unittest.TestCase):
    def test_scan_png_without_external_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            img_path = Path(tmp) / "sample.png"
            Image.new("RGB", (4, 4), color=(255, 0, 0)).save(img_path)

            report = scan_file(str(img_path), output_root=tmp, timeout=1)
            self.assertIn("summary", report)
            self.assertIn("steps", report)
            self.assertTrue(any(step["name"] == "RGB Analysis" for step in report["steps"]))


if __name__ == "__main__":
    unittest.main()
