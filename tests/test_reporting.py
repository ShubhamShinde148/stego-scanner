import unittest

from reporting import format_summary, report_to_text


class ReportingTests(unittest.TestCase):
    def test_summary_output(self):
        report = {
            "summary": {
                "ioc_count": 2,
                "suspicious_metadata_count": 1,
                "carved_files_count": 3,
            },
            "indicators": ["flag{x}"],
            "steps": [],
            "entropy_findings": [],
            "offset_findings": [],
        }
        summary = format_summary(report)
        self.assertIn("IOC(s)", summary)
        text = report_to_text(report)
        self.assertIn("Stego Scanner Report", text)


if __name__ == "__main__":
    unittest.main()
