"""Regression tests for live terminal output and Nuclei web-target classification."""

import io
import json
import sys
import unittest
from unittest.mock import patch

import flarestrike
from core.runner import run
from core.scope import Scope
from modules import detection, fingerprint


NMAP_XML = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https" product="nginx" version="1.24.0"/></port></ports></host></nmaprun>"""


class BannerTests(unittest.TestCase):
    def test_banner_contains_tool_name_and_authorized_use_notice(self):
        with patch.object(flarestrike.console, "print") as mocked:
            flarestrike.print_banner()
        output = "\n".join(str(call.args[0]) for call in mocked.call_args_list)
        self.assertIn("FlareStrike", output)
        self.assertIn("LEGAL", output)
        self.assertIn("Authorized security testing only", output)


class LiveRunnerTests(unittest.TestCase):
    def test_live_runner_captures_stdout_and_stderr(self):
        code = (
            "import sys; "
            "print('LIVE_STDOUT_MARKER', flush=True); "
            "print('LIVE_STDERR_MARKER', file=sys.stderr, flush=True)"
        )
        rc, stdout, stderr = run(
            [sys.executable, "-c", code],
            timeout=10,
            quiet=True,
            live_output=True,
            progress_label="Test live output",
        )
        self.assertEqual(rc, 0)
        self.assertIn("LIVE_STDOUT_MARKER", stdout)
        self.assertIn("LIVE_STDERR_MARKER", stderr)

    def test_ctrl_c_kills_the_scanner_process(self):
        class FakeProcess:
            pid = 456
            returncode = 0

            def __init__(self):
                self.stdout = io.StringIO("")
                self.stderr = io.StringIO("")
                self.wait_calls = 0

            def wait(self, timeout=None):
                self.wait_calls += 1
                if self.wait_calls == 1:
                    raise KeyboardInterrupt
                return 0

            def kill(self):
                return None

        process = FakeProcess()
        with patch("core.runner.subprocess.Popen", return_value=process), \
             patch("core.runner._kill_process_group") as kill_group:
            with self.assertRaises(KeyboardInterrupt):
                run(
                    ["fake-scanner"],
                    timeout=10,
                    quiet=True,
                    live_output=True,
                    progress_label="Interrupt test",
                )
        kill_group.assert_called_once_with(process)
        self.assertEqual(process.wait_calls, 2)


class FingerprintLiveTests(unittest.TestCase):
    def test_unprivileged_process_skips_masscan_before_running_it(self):
        scope = Scope("192.0.2.10")
        scope.confirmed = True

        with patch.object(fingerprint, "has_raw_socket_privileges", return_value=False), \
             patch.object(fingerprint, "find_binary", return_value="/usr/bin/nmap"), \
             patch.object(fingerprint, "run", return_value=(0, NMAP_XML, "")) as mocked:
            result = fingerprint.scan("192.0.2.10", scope)

        command = mocked.call_args.args[0]
        self.assertIn("-sT", command)
        self.assertIn("--stats-every", command)
        self.assertEqual(result["discovery"], "nmap-connect-all-ports")
        self.assertEqual(len(result["services"]), 1)
        self.assertEqual(mocked.call_count, 1)
        self.assertTrue(any("CAP_NET_RAW" in item for item in result["warnings"]))

    def test_masscan_live_output_without_invalid_output_flush_flag(self):
        scope = Scope("192.0.2.10")
        scope.confirmed = True
        masscan_output = "open tcp 443 192.0.2.10 1700000000\n"

        def fake_run(command, **kwargs):
            if command[0] == "/usr/bin/masscan":
                return 0, masscan_output, ""
            return 0, NMAP_XML, ""

        with patch.object(fingerprint, "has_raw_socket_privileges", return_value=True), \
             patch.object(
                 fingerprint, "find_binary",
                 side_effect=lambda name: f"/usr/bin/{name}",
             ), \
             patch.object(fingerprint, "run", side_effect=fake_run) as mocked:
            result = fingerprint.scan("192.0.2.10", scope)

        masscan_call = mocked.call_args_list[0]
        self.assertNotIn("--output-flush", masscan_call.args[0])
        nmap_command = mocked.call_args_list[1].args[0]
        self.assertIn("-sT", nmap_command)
        self.assertNotIn("--open", nmap_command)
        self.assertTrue(masscan_call.kwargs["live_output"])
        self.assertEqual(result["services"][0]["port"], 443)

    def test_nmap_fallback_requests_periodic_live_status_and_xml_file(self):
        scope = Scope("192.0.2.10")
        scope.confirmed = True
        with patch.object(fingerprint, "has_raw_socket_privileges", return_value=False), \
             patch.object(fingerprint, "find_binary", return_value="/usr/bin/nmap"), \
             patch.object(fingerprint, "run", return_value=(0, NMAP_XML, "")) as mocked:
            fingerprint.scan("192.0.2.10", scope)

        command = mocked.call_args.args[0]
        self.assertIn("--stats-every", command)
        self.assertIn("10s", command)
        self.assertIn("-v", command)
        self.assertTrue(mocked.call_args.kwargs["live_output"])
        output_file = command[command.index("-oX") + 1]
        self.assertNotEqual(output_file, "-")


class NucleiTargetTests(unittest.TestCase):
    def test_generic_ssl_is_not_treated_as_http(self):
        scope = Scope("192.0.2.0/24")
        scope.confirmed = True
        services = [
            {"host": "192.0.2.10", "port": 443, "service": "ssl"},
            {"host": "192.0.2.10", "port": 8443, "service": "https"},
            {"host": "192.0.2.10", "port": 2087, "service": "ssl/http"},
            {"host": "192.0.2.10", "port": 22, "service": "ssh"},
        ]
        targets = detection.build_web_targets("192.0.2.0/24", services, scope)
        self.assertEqual(targets, ["https://192.0.2.10:2087", "https://192.0.2.10:8443"])

    def test_nuclei_uses_terminal_spinner_without_printing_raw_json(self):
        scope = Scope("192.0.2.10")
        scope.confirmed = True
        services = [{"host": "192.0.2.10", "port": 443, "service": "https"}]
        output = json.dumps(
            {"matched-at": "https://192.0.2.10", "info": {"name": "Example", "severity": "high"}}
        )
        with patch.object(detection, "find_binary", return_value="/usr/bin/nuclei"), \
             patch.object(detection, "run", return_value=(0, output, "")) as mocked:
            findings, status = detection.detect("192.0.2.10", services, scope)

        self.assertEqual(len(findings), 1)
        self.assertTrue(status["ran"])
        self.assertTrue(mocked.call_args.kwargs["live_output"])
        self.assertFalse(mocked.call_args.kwargs["show_output"])


if __name__ == "__main__":
    unittest.main()
