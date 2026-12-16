import json
import tempfile
import unittest
from pathlib import Path

from core.scope import Scope
from modules.detection import build_web_targets, extract_cves
from modules.msf_assist import generate_rc
from reporters.json_report import write_report


class ReportingAndHelperTests(unittest.TestCase):
    def setUp(self):
        self.scope = Scope("192.0.2.0/24")
        self.scope.confirmed = True

    def test_build_web_targets_uses_each_host_and_deduplicates(self):
        services = [
            {"host": "192.0.2.10", "port": 80, "service": "http"},
            {"host": "192.0.2.10", "port": 443, "service": "https"},
            {"host": "192.0.2.11", "port": 8080, "service": "http"},
            {"host": "192.0.2.10", "port": 80, "service": "http"},
        ]
        self.assertEqual(
            build_web_targets("192.0.2.0/24", services, self.scope),
            ["http://192.0.2.10", "http://192.0.2.11:8080", "https://192.0.2.10"],
        )

    def test_build_web_targets_rejects_out_of_scope_host(self):
        services = [{"host": "198.51.100.10", "port": 80, "service": "http"}]
        with self.assertRaises(PermissionError):
            build_web_targets("192.0.2.0/24", services, self.scope)

    def test_cve_extraction_handles_string_and_list(self):
        findings = [
            {"info": {"classification": {"cve-id": "CVE-2024-0001"}}},
            {"info": {"classification": {"cve-id": ["CVE-2024-0001", "CVE-2024-0002"]}}},
        ]
        cves = extract_cves(findings, [])
        self.assertEqual([entry["cve"] for entry in cves], ["CVE-2024-0001", "CVE-2024-0002"])

    def test_rc_rejects_command_injection_in_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            selected = [{"source": "metasploit", "module": "exploit/test; exit", "port": 80}]
            self.assertEqual(generate_rc("192.0.2.10", selected, tmp), [])
            self.assertEqual(list(Path(tmp).glob("*.rc")), [])

    def test_rc_accepts_valid_module_and_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            selected = [{"source": "metasploit", "module": "exploit/multi/http/test", "port": 443}]
            files = generate_rc("192.0.2.10", selected, tmp)
            self.assertEqual(len(files), 1)
            content = Path(files[0]).read_text(encoding="utf-8")
            self.assertIn("set RHOSTS 192.0.2.10/32", content)
            self.assertIn("set RPORT 443", content)
            self.assertNotIn("exploit -j", content)

    def test_report_is_timestamped_and_json_serializable(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_report(
                "192.0.2.0/24", {"services": []}, [], [], [], [], tmp,
                evidence_files=["outputs/evidence.json"], scope_confirmed=True,
            )
            self.assertTrue(Path(path).is_file())
            payload = json.loads(Path(path).read_text(encoding="utf-8"))
            self.assertTrue(payload["scope_confirmed"])
            self.assertEqual(payload["execution_status"], "not_executed_by_flarestrike")
            self.assertEqual(payload["evidence_files"], ["outputs/evidence.json"])


if __name__ == "__main__":
    unittest.main()
