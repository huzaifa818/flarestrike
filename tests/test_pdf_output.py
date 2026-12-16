"""Regression tests for -o FILE.pdf output (replacing --out-dir)."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import flarestrike
from reporters.pdf_report import write_pdf_report


class PdfOutputTests(unittest.TestCase):
    def test_short_output_flag(self):
        args = flarestrike.parse_args(
            ["-t", "192.0.2.10", "--confirm-scope", "-o", "report.pdf"]
        )
        self.assertEqual(args.output, "report.pdf")

    def test_long_output_flag(self):
        args = flarestrike.parse_args(
            ["-t", "192.0.2.10", "--confirm-scope", "--output", "reports/scan.PDF"]
        )
        self.assertEqual(args.output, "reports/scan.PDF")

    def test_output_must_be_pdf(self):
        with self.assertRaises(SystemExit):
            flarestrike.parse_args(
                ["-t", "192.0.2.10", "--confirm-scope", "-o", "report.json"]
            )

    def test_old_out_dir_flag_removed(self):
        with self.assertRaises(SystemExit):
            flarestrike.parse_args(
                ["-t", "192.0.2.10", "--confirm-scope", "--out-dir", "outputs"]
            )

    def test_write_pdf_report_creates_parent_and_pdf(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "nested" / "my-report.pdf"
            path = write_pdf_report(
                str(output),
                "192.0.2.10",
                {
                    "discovery": "nmap-connect-all-ports",
                    "hosts": ["192.0.2.10"],
                    "ports": [443],
                    "services": [
                        {"host": "192.0.2.10", "port": 443, "service": "https"}
                    ],
                    "warnings": [],
                },
                [],
                [],
                [],
                [],
                scope_confirmed=True,
                stages={"detection": {"ran": False, "error": "nuclei missing"}},
                version="1.1.0",
            )
            self.assertEqual(Path(path), output)
            data = output.read_bytes()
            self.assertTrue(data.startswith(b"%PDF-1.4"))
            self.assertIn(b"FlareStrike Security Assessment Report", data)
            self.assertIn(b"Target: 192.0.2.10", data)
            self.assertIn(b"zero findings does not prove", data)
            self.assertTrue(data.rstrip().endswith(b"%%EOF"))

    def test_write_pdf_report_rejects_non_pdf(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                write_pdf_report(
                    str(Path(tmp) / "report.txt"),
                    "192.0.2.10", {}, [], [], [], [],
                )

    def test_main_writes_exact_pdf_path(self):
        fingerprint_result = {
            "discovery": "nmap-connect-all-ports",
            "hosts": [],
            "ports": [],
            "services": [],
            "warnings": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "chosen-name.pdf"
            with patch.object(flarestrike.Scope, "confirm", return_value=True), \
                 patch.object(
                     flarestrike.fingerprint, "scan", return_value=fingerprint_result
                 ):
                rc = flarestrike.main(
                    ["-t", "192.0.2.10", "--confirm-scope", "-o", str(output)]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(output.is_file())
            self.assertTrue(output.read_bytes().startswith(b"%PDF-"))

    def test_main_without_output_writes_no_report(self):
        fingerprint_result = {
            "discovery": "nmap-connect-all-ports",
            "hosts": [],
            "ports": [],
            "services": [],
            "warnings": [],
        }
        with patch.object(flarestrike.Scope, "confirm", return_value=True), \
             patch.object(
                 flarestrike.fingerprint, "scan", return_value=fingerprint_result
             ), \
             patch.object(flarestrike, "write_pdf_report") as writer:
            rc = flarestrike.main(["-t", "192.0.2.10", "--confirm-scope"])
        self.assertEqual(rc, 0)
        writer.assert_not_called()


if __name__ == "__main__":
    unittest.main()
