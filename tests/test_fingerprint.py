import unittest

from core.scope import Scope
from modules.fingerprint import parse_masscan_list, parse_nmap_xml


class FingerprintTests(unittest.TestCase):
    def test_masscan_parses_valid_open_tcp_records(self):
        data = """open tcp 443 192.0.2.10 1700000000
open tcp 80 192.0.2.10 1700000001
open udp 53 192.0.2.10 1700000002
open tcp 70000 192.0.2.11 1700000003
invalid line
"""
        self.assertEqual(parse_masscan_list(data), {"192.0.2.10": [80, 443]})

    def test_nmap_parser_preserves_attributes_on_empty_element(self):
        xml = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https" product="nginx" version="1.24.0"/></port></ports></host></nmaprun>"""
        scope = Scope("192.0.2.0/24")
        scope.confirmed = True
        services = parse_nmap_xml(xml, scope)
        self.assertEqual(len(services), 1)
        self.assertEqual(services[0]["host"], "192.0.2.10")
        self.assertEqual(services[0]["product"], "nginx")
        self.assertEqual(services[0]["version"], "1.24.0")

    def test_nmap_parser_keeps_open_filtered_state(self):
        xml = """<nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="2087"><state state="open|filtered"/>
<service name="http" tunnel="ssl" product="nginx"/></port></ports></host></nmaprun>"""
        services = parse_nmap_xml(xml)
        self.assertEqual(services[0]["state"], "open|filtered")
        self.assertEqual(services[0]["service"], "ssl/http")

    def test_nmap_parser_rejects_out_of_scope_host(self):
        xml = """<nmaprun><host><address addr="198.51.100.2" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/></port></ports></host></nmaprun>"""
        scope = Scope("192.0.2.0/24")
        scope.confirmed = True
        with self.assertRaises(PermissionError):
            parse_nmap_xml(xml, scope)


if __name__ == "__main__":
    unittest.main()
