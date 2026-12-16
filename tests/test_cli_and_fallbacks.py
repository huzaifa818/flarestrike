"""Regression tests: -t flag, y/Y confirm, --update, missing-tool fallbacks."""

import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import flarestrike
from core import updater
from core.scope import Scope
from modules import detection, exploit_match, fingerprint, msf_assist, operator_gate

NMAP_XML = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https" product="nginx" version="1.24.0"/></port></ports></host></nmaprun>"""


def confirmed_scope(target="192.0.2.10"):
    scope = Scope(target)
    scope.confirmed = True
    return scope


class CliTests(unittest.TestCase):
    def test_short_target_flag(self):
        args = flarestrike.parse_args(["-t", "192.0.2.10", "--confirm-scope"])
        self.assertEqual(args.target, "192.0.2.10")
        self.assertTrue(args.confirm_scope)

    def test_long_target_flag_still_works(self):
        args = flarestrike.parse_args(["--target", "192.0.2.10", "--confirm-scope"])
        self.assertEqual(args.target, "192.0.2.10")

    def test_update_needs_no_target(self):
        args = flarestrike.parse_args(["--update"])
        self.assertTrue(args.update)

    def test_target_required_without_update(self):
        with self.assertRaises(SystemExit):
            flarestrike.parse_args(["--confirm-scope"])


class ConfirmTests(unittest.TestCase):
    def test_y_and_capital_y_confirm(self):
        for answer in ("y", "Y", "yes"):
            scope = Scope("192.0.2.10")
            self.assertTrue(scope.confirm(input_fn=lambda a=answer: a), answer)
            self.assertTrue(scope.confirmed)

    def test_anything_else_aborts(self):
        for answer in ("", "n", "no", "YES-I-HAVE-AUTHORIZATION"):
            scope = Scope("192.0.2.10")
            self.assertFalse(scope.confirm(input_fn=lambda a=answer: a), answer)
            self.assertFalse(scope.confirmed)

    def test_canonical_target(self):
        self.assertEqual(Scope("192.0.2.10").target, "192.0.2.10")
        self.assertEqual(Scope("192.0.2.10/28").target, "192.0.2.0/28")


class FingerprintFallbackTests(unittest.TestCase):
    def test_missing_masscan_falls_back_to_nmap(self):
        scope = confirmed_scope()
        with patch.object(fingerprint, "find_binary",
                          side_effect=lambda name: "/usr/bin/nmap" if name == "nmap" else None), \
             patch.object(fingerprint, "run", return_value=(0, NMAP_XML, "")) as mocked:
            result = fingerprint.scan("192.0.2.10", scope)
        cmd = mocked.call_args.args[0]
        self.assertIn("-sT", cmd)
        self.assertIn("-p-", cmd)
        self.assertEqual(result["discovery"], "nmap-connect-all-ports")
        self.assertEqual(len(result["services"]), 1)
        self.assertTrue(any("Masscan not found" in w for w in result["warnings"]))

    def test_masscan_failure_falls_back_to_nmap(self):
        scope = confirmed_scope()
        runs = [(1, "", "masscan: permission denied"), (0, NMAP_XML, "")]
        with patch.object(fingerprint, "has_raw_socket_privileges", return_value=True), \
             patch.object(fingerprint, "find_binary", side_effect=lambda name: f"/usr/bin/{name}"), \
             patch.object(fingerprint, "run", side_effect=runs):
            result = fingerprint.scan("192.0.2.10", scope)
        self.assertEqual(len(result["services"]), 1)
        self.assertTrue(any("Masscan failed" in w for w in result["warnings"]))

    def test_masscan_empty_small_scope_verified_by_nmap(self):
        scope = confirmed_scope()
        runs = [(0, "", ""), (0, NMAP_XML, "")]
        with patch.object(fingerprint, "has_raw_socket_privileges", return_value=True), \
             patch.object(fingerprint, "find_binary", side_effect=lambda name: f"/usr/bin/{name}"), \
             patch.object(fingerprint, "run", side_effect=runs):
            result = fingerprint.scan("192.0.2.10", scope)
        self.assertEqual(len(result["services"]), 1)

    def test_missing_nmap_is_clear_error(self):
        scope = confirmed_scope()
        with patch.object(fingerprint, "find_binary", return_value=None):
            with self.assertRaises(RuntimeError) as ctx:
                fingerprint.scan("192.0.2.10", scope)
        self.assertIn("apt install nmap", str(ctx.exception))

    def test_cidr_fallback_uses_top_ports_and_says_so(self):
        scope = confirmed_scope("192.0.2.0/28")
        with patch.object(fingerprint, "find_binary",
                          side_effect=lambda name: "/usr/bin/nmap" if name == "nmap" else None), \
             patch.object(fingerprint, "run", return_value=(0, NMAP_XML, "")) as mocked:
            result = fingerprint.scan("192.0.2.0/28", scope)
        self.assertIn("--top-ports", mocked.call_args.args[0])
        self.assertEqual(result["discovery"], "nmap-connect-top-1000")
        self.assertTrue(any("top 1000" in w for w in result["warnings"]))


class OptionalStageTests(unittest.TestCase):
    def test_missing_nuclei_skips_stage(self):
        scope = confirmed_scope()
        services = [{"host": "192.0.2.10", "port": 443, "service": "https"}]
        with patch.object(detection, "find_binary", return_value=None):
            findings, status = detection.detect("192.0.2.10", services, scope)
        self.assertEqual(findings, [])
        self.assertFalse(status["ran"])
        self.assertIn("apt install nuclei", status["error"])

    def test_nuclei_out_of_scope_record_dropped_not_fatal(self):
        scope = confirmed_scope()
        services = [{"host": "192.0.2.10", "port": 443, "service": "https"}]
        out = "\n".join([
            json.dumps({"matched-at": "https://192.0.2.10", "info": {}}),
            json.dumps({"matched-at": "https://198.51.100.9", "info": {}}),
        ])
        with patch.object(detection, "find_binary", return_value="/usr/bin/nuclei"), \
             patch.object(detection, "run", return_value=(0, out, "")):
            findings, status = detection.detect("192.0.2.10", services, scope)
        self.assertEqual(len(findings), 1)
        self.assertTrue(status["ran"])

    def test_missing_searchsploit_and_msf_skips_stage(self):
        services = [{"host": "192.0.2.10", "port": 443, "service": "https",
                     "product": "nginx", "version": "1.24.0"}]
        with patch.object(exploit_match, "find_binary", return_value=None):
            matches, status = exploit_match.match_exploits(services)
        self.assertEqual(matches, [])
        self.assertFalse(status["ran"])

    def test_query_terms_cached_and_dash_terms_dropped(self):
        services = [
            {"host": "192.0.2.10", "port": 80, "service": "http",
             "product": "Apache -oProxyCommand httpd", "version": "2.4"},
            {"host": "192.0.2.11", "port": 80, "service": "http",
             "product": "Apache -oProxyCommand httpd", "version": "2.4"},
        ]
        payload = json.dumps({"RESULTS_EXPLOIT": [
            {"Title": "t", "Path": "exploits/1.py", "Codes": "CVE-1"}]})
        with patch.object(exploit_match, "find_binary",
                          side_effect=lambda name: "/usr/bin/searchsploit" if name == "searchsploit" else None), \
             patch.object(exploit_match, "run", return_value=(0, payload, "")) as mocked:
            matches, status = exploit_match.match_exploits(services)
        self.assertEqual(mocked.call_count, 1)
        cmd = mocked.call_args.args[0]
        self.assertNotIn("-oProxyCommand", cmd)
        self.assertEqual(len(matches), 2)
        self.assertTrue(status["ran"])


class RcAndGateTests(unittest.TestCase):
    def test_rc_uses_specific_host_not_whole_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            selected = [{"source": "metasploit", "module": "exploit/multi/http/test",
                         "port": 443, "host": "192.0.2.10"}]
            files = msf_assist.generate_rc("192.0.2.0/28", selected, tmp)
            self.assertEqual(len(files), 1)
            content = Path(files[0]).read_text(encoding="utf-8")
            self.assertIn("set RHOSTS 192.0.2.10\n", content)
            self.assertNotIn("192.0.2.0/28", content.split("set RHOSTS")[1])

    def test_rc_skips_out_of_scope_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            selected = [{"source": "metasploit", "module": "exploit/multi/http/test",
                         "port": 443, "host": "198.51.100.9"}]
            self.assertEqual(msf_assist.generate_rc("192.0.2.0/28", selected, tmp), [])

    def test_operator_gate_survives_brackets_in_title(self):
        matches = [{"source": "searchsploit", "host": "192.0.2.10", "port": 80,
                    "service": "http", "path": "exploits/[x].py",
                    "title": "[bold]not markup[/bold]"}]
        self.assertEqual(operator_gate.present_and_select(matches, input_fn=lambda _p: "1"),
                         matches)
        self.assertEqual(operator_gate.present_and_select(matches, input_fn=lambda _p: "none"),
                         [])


class UpdaterTests(unittest.TestCase):
    def test_archive_update_backs_up_and_skips_user_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "flarestrike.py").write_text("old", encoding="utf-8")
            (root / "outputs").mkdir()
            (root / "outputs" / "keep.json").write_text("keep", encoding="utf-8")
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr("flarestrike-main/flarestrike.py", "new")
                archive.writestr("flarestrike-main/outputs/evil.json", "evil")
                archive.writestr("flarestrike-main/../escape.py", "escape")
            payload = buffer.getvalue()

            class Response(io.BytesIO):
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            rc = updater.update(root=root, opener=lambda req: Response(payload))
            self.assertEqual(rc, 0)
            self.assertEqual((root / "flarestrike.py").read_text(encoding="utf-8"), "new")
            self.assertEqual((root / "outputs" / "keep.json").read_text(encoding="utf-8"), "keep")
            self.assertFalse((root / "outputs" / "evil.json").exists())
            self.assertFalse((root.parent / "escape.py").exists())
            backups = list(root.glob(".flarestrike-backup-*/flarestrike.py"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(encoding="utf-8"), "old")


if __name__ == "__main__":
    unittest.main()
