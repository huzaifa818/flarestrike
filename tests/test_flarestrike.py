"""Unit tests — koi network scan nahi, sirf parsing/scope logic."""
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.scope import Scope
from modules.detection import extract_cves
from modules.exploit_match import _clean_query
from modules.fingerprint import parse_nmap_xml


def _confirmed(target):
    scope = Scope(target_ip=target)
    with patch("builtins.input", return_value="YES-I-HAVE-AUTHORIZATION"):
        assert scope.confirm()
    return scope


def test_single_ip_scope():
    scope = _confirmed("10.10.10.42")
    assert scope.hosts() == ["10.10.10.42"]
    assert scope.is_allowed("10.10.10.42")
    assert not scope.is_allowed("10.10.10.43")


def test_cidr_scope_hosts():
    scope = _confirmed("10.10.10.0/30")
    assert scope.hosts() == ["10.10.10.1", "10.10.10.2"]
    assert scope.is_allowed("10.10.10.0/30")
    assert not scope.is_allowed("10.10.11.1")


def test_big_cidr_rejected():
    scope = Scope(target_ip="10.0.0.0/16")
    assert not scope.confirm()


def test_hostname_rejected():
    scope = Scope(target_ip="example.com")
    assert not scope.confirm()


def test_parse_nmap_xml():
    xml = """<nmaprun><host><ports>
    <port protocol="tcp" portid="80"><state state="open"/>
    <service name="http" product="Apache" version="2.4.49"/></port>
    <port protocol="tcp" portid="22"><state state="closed"/>
    <service name="ssh"/></port>
    </ports></host></nmaprun>"""
    services = parse_nmap_xml(xml)
    assert len(services) == 1
    assert services[0]["product"] == "Apache"


def test_extract_cves_string_and_list():
    findings = [
        {"info": {"name": "a", "severity": "high",
                  "classification": {"cve-id": "CVE-2021-41773,CVE-2021-42013"}}},
        {"info": {"name": "b", "severity": "critical",
                  "classification": {"cve-id": ["CVE-2021-41773"]}}},
    ]
    cves = extract_cves(findings, [])
    assert [c["cve"] for c in cves] == ["CVE-2021-41773", "CVE-2021-42013"]


def test_clean_query_blocks_msf_injection():
    assert ";" not in _clean_query("apache; exploit")
    assert _clean_query("Apache 2.4.49") == "Apache 2.4.49"
